//
// Elevation guard and UEFI certificate state classification.
//
// Each of the five secure boot policy variables (PK, KEK, db, dbx,
// CurrentPolicy) is read from firmware and compared against the tail of
// the stored production and development patterns, which come from DPP or,
// for CurrentPolicy, from the EFIESP partition.
//

#include "lifecycle_internal.h"
#include <stdio.h>
#include <string.h>
#include <vector>

namespace npetsec {

#define DRIVER_COMMAND_SD_AUTHENTICATED     0x13
#define DRIVER_COMMAND_DPP_SIZE             0x1f
#define DRIVER_COMMAND_DPP_READ             0x20
#define DRIVER_COMMAND_UEFI_READ            0x28
#define DRIVER_COMMAND_UEFI_SIZE            0x2e
#define DRIVER_COMMAND_AUTH_WINDOW          0x38

#define DPP_PATH_CHARS                      150
#define DPP_READ_OFFSET_FIELD               300
#define DPP_READ_LENGTH_FIELD               304
#define DPP_READ_REQUEST_BYTES              308
#define DPP_READ_REPLY_EXTRA_BYTES          7
#define DPP_READ_REPLY_DATA_OFFSET          4

#define UEFI_NAME_CHARS                     40
#define UEFI_REQUEST_GUID_OFFSET            80
#define UEFI_REQUEST_SIZE_OFFSET            96
#define UEFI_SIZE_REQUEST_BYTES             96
#define UEFI_READ_REQUEST_BYTES             100
#define UEFI_READ_REPLY_EXTRA_BYTES         11
#define UEFI_READ_REPLY_DATA_OFFSET         8

#define SECURE_POLICY_COUNT                 5
#define SECURE_POLICY_PK                    0

//
// Authentication window types accepted by a strict elevation check.
//
#define AUTH_WINDOW_TYPE_0101               0x101
#define AUTH_WINDOW_TYPE_0300               0x300

//
// Per-variable states reported by NPETSEC_GetUefiCertStates.
//
enum UefiCertState : uint32_t {
    UefiCertUnknown = 1,                // present, matches neither pattern
    UefiCertAbsent = 2,
    UefiCertDevelopment = 3,
    UefiCertProduction = 4
};

static void execute(Channel *channel, uint32_t command, const void *input, uint32_t input_size,
                    void *output, uint32_t output_size)
{
    channel->vtable->execute(channel, command, input, input_size, output, output_size);
}

static void path_name(const char *name, wchar_t (&result)[DPP_PATH_CHARS])
{
    if (strlen(name) > DPP_PATH_CHARS - 1)
        throw Error(30002, "Too long path name.");

    swprintf_s(result, DPP_PATH_CHARS, L"%hs", name);
}

//
// Original 0x12270: size of a DPP file.
//
uint32_t dpp_file_size(Channel *channel, const char *name)
{
    //
    // Checked-image stack fill: the path tail and an unanswered size stay
    // 0xCC.
    //
    wchar_t path[DPP_PATH_CHARS];
    memset(path, 0xcc, sizeof(path));
    path_name(name, path);

    uint32_t length = 0xcccccccc;
    execute(channel, DRIVER_COMMAND_DPP_SIZE, path, sizeof(path), &length, sizeof(length));

    return length;
}

//
// Original 0x12368: reads length bytes of a DPP file at offset.
//
void dpp_read_file(Channel *channel, const char *name, uint32_t offset,
                   void *output, uint32_t length)
{
    //
    // Checked-image stack fill: the unconverted path tail stays 0xCC.
    //
    unsigned char request[DPP_READ_REQUEST_BYTES];
    wchar_t path[DPP_PATH_CHARS];

    memset(path, 0xcc, sizeof(path));
    path_name(name, path);

    memcpy(request, path, sizeof(path));
    memcpy(request + DPP_READ_OFFSET_FIELD, &offset, 4);
    memcpy(request + DPP_READ_LENGTH_FIELD, &length, 4);

    std::vector<unsigned char> reply(length + DPP_READ_REPLY_EXTRA_BYTES, 0);
    execute(channel,
            DRIVER_COMMAND_DPP_READ,
            request,
            sizeof(request),
            reply.data(),
            static_cast<uint32_t>(reply.size()));

    uint32_t count;
    memcpy(&count, reply.data(), 4);

    if (count != length) {
        char text[160];
        sprintf_s(text,
                  "Reading data from file failed (tried %d bytes, only got %d bytes.",
                  static_cast<int32_t>(length),
                  static_cast<int32_t>(count));
        throw Error(20002, text);
    }

    memcpy_s(output, length, reply.data() + DPP_READ_REPLY_DATA_OFFSET, length);
}

//
// Loads a stored certificate pattern from DPP or from the EFIESP security
// folder.  The read-failure message reuses the size-failure text, as in
// the original.
//
static std::vector<unsigned char> pattern(Channel *channel, const char *name, bool dpp)
{
    if (dpp) {
        uint32_t size = dpp_file_size(channel, name);
        std::vector<unsigned char> data(size);

        dpp_read_file(channel, name, 0, data.data(), size);
        return data;
    }

    std::string path = std::string("C:\\efiesp\\MMO\\Security\\") + name;
    HANDLE file = driver_api.create_file(path.c_str(),
                                         GENERIC_READ,
                                         0,
                                         0,
                                         OPEN_EXISTING,
                                         FILE_ATTRIBUTE_NORMAL,
                                         0);
    if (file == INVALID_HANDLE_VALUE) {
        char text[180];
        sprintf_s(text, "Cannot open efiesp cert file (%d).", static_cast<int32_t>(driver_api.last_error()));
        throw Error(30003, text);
    }

    DWORD size = driver_api.file_size(file, 0);
    if (size == INVALID_FILE_SIZE) {
        driver_api.close(file);

        char text[180];
        sprintf_s(text, "Unable to read size of efiesp cert file (%d).", static_cast<int32_t>(driver_api.last_error()));
        throw Error(20002, text);
    }

    std::vector<unsigned char> data(size);
    DWORD read = 0;

    if (!driver_api.read_file(file, data.data(), size, &read, 0)) {
        driver_api.close(file);

        char text[180];
        sprintf_s(text, "Unable to read size of efiesp cert file (%d).", static_cast<int32_t>(driver_api.last_error()));
        throw Error(20002, text);
    }

    driver_api.close(file);
    data.resize(read);

    return data;
}

struct Policy {
    unsigned char guid[16];
    const wchar_t *name;
    const char *production;
    const char *development;
    bool dpp;
};

static const Policy policies[] = {
#include "secure_policies.inc"
};

//
// Reads a policy variable from firmware; an empty vector means absent.
//
static std::vector<unsigned char> firmware(Channel *channel, const Policy &policy)
{
    unsigned char request[UEFI_READ_REQUEST_BYTES] = {};
    wchar_t name[UEFI_NAME_CHARS] = {};

    wcscpy_s(name, UEFI_NAME_CHARS, policy.name);
    memcpy(request, name, sizeof(name));
    memcpy(request + UEFI_REQUEST_GUID_OFFSET, policy.guid, 16);

    uint32_t size = 0;
    execute(channel, DRIVER_COMMAND_UEFI_SIZE, request, UEFI_SIZE_REQUEST_BYTES, &size, 4);

    if (!size)
        return {};

    memcpy(request + UEFI_REQUEST_SIZE_OFFSET, &size, 4);

    std::vector<unsigned char> reply(size + UEFI_READ_REPLY_EXTRA_BYTES, 0);
    execute(channel,
            DRIVER_COMMAND_UEFI_READ,
            request,
            sizeof(request),
            reply.data(),
            static_cast<uint32_t>(reply.size()));

    uint32_t count = 0;
    memcpy(&count, reply.data(), 4);

    std::vector<unsigned char> result(count);
    memcpy_s(result.data(), count, reply.data() + UEFI_READ_REPLY_DATA_OFFSET, count);

    return result;
}

//
// True unless the firmware data equals the suffix of the stored pattern.
// Empty or short patterns never match.
//
static bool differs(Channel *channel, const std::vector<unsigned char> &data,
                    const char *name, bool dpp)
{
    if (!name)
        return true;

    std::vector<unsigned char> expected = pattern(channel, name, dpp);

    if (expected.empty() || expected.size() < data.size())
        return true;

    return memcmp(data.data(), expected.data() + expected.size() - data.size(), data.size()) != 0;
}

//
// Original 0x30a40: fills states[5] with UefiCertState values.
//
void get_uefi_cert_states(Channel *channel, uint32_t *states)
{
    LogContext temporary("Config");

    for (unsigned i = 0; i != SECURE_POLICY_COUNT; ++i) {
        const Policy &policy = policies[i];
        std::vector<unsigned char> value = firmware(channel, policy);

        if (value.empty())
            states[i] = UefiCertAbsent;
        else if (!differs(channel, value, policy.production, policy.dpp))
            states[i] = UefiCertProduction;
        else if (!differs(channel, value, policy.development, policy.dpp))
            states[i] = UefiCertDevelopment;
        else
            states[i] = UefiCertUnknown;
    }
}

//
// Original 0x139f8: elevation guard.  Permits when SuperDongle is disabled
// (is_production_done), when PK is absent, when SuperDongle is authenticated, or
// when an authentication window is active (and, if strict, of type 0x101
// or 0x300).  Otherwise throws 20007.
//
void check_elevation(Config *config, int32_t strict)
{
    LogContext temporary("Mode");

    if (!is_production_done(config->channel))
        return;

    uint32_t states[SECURE_POLICY_COUNT] = {};
    get_uefi_cert_states(config->channel, states);

    if (states[SECURE_POLICY_PK] == UefiCertAbsent)
        return;

    uint8_t authenticated = 0;
    execute(config->channel, DRIVER_COMMAND_SD_AUTHENTICATED, 0, 0, &authenticated, 1);

    unsigned char window[8] = {};
    execute(config->channel, DRIVER_COMMAND_AUTH_WINDOW, 0, 0, window, sizeof(window));

    uint32_t type;
    memcpy(&type, window + 4, 4);

    bool valid = window[0] != 0 &&
                 (!strict || type == AUTH_WINDOW_TYPE_0101 || type == AUTH_WINDOW_TYPE_0300);

    if (!authenticated && !valid)
        throw Error(20007, "Operation not allowed.");
}

}

//
// Original 0x166e1.
//
extern "C" NPETSEC_STATUS NPETSEC_GetUefiCertStates(uint32_t states[5])
{
    return npetsec::boundary([&] {
        npetsec::enter_export("NPETSEC_GetUefiCertStates");
        npetsec::get_uefi_cert_states(npetsec::g_channel, states);
    });
}
