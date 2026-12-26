//
// UEFI-variable backed platform queries: anti-theft presence, FFU
// configuration options, production-done state and manufacturing data.
//
// UEFI requests carry a 40-character UTF-16 name, the vendor GUID at 80,
// the capacity (read) or size and attributes (write) at 96/100 and write
// data at 104.  Read replies hold the returned count at 0 and data at 8.
//

#include "recovery_internal.h"
#include <memory>
#include <string.h>

#define DRIVER_COMMAND_SD_ENABLED           0x0d
#define DRIVER_COMMAND_UEFI_READ            0x28
#define DRIVER_COMMAND_UEFI_WRITE           0x29

#define UEFI_NAME_CHARS                     40
#define UEFI_REQUEST_GUID_OFFSET            80
#define UEFI_REQUEST_SIZE_OFFSET            96
#define UEFI_REQUEST_ATTRIBUTES_OFFSET      100
#define UEFI_REQUEST_DATA_OFFSET            104
#define UEFI_READ_REQUEST_BYTES             100
#define UEFI_READ_REPLY_DATA_OFFSET         8
#define UEFI_READ_REPLY_EXTRA_BYTES         11
#define UEFI_WRITE_REQUEST_EXTRA_BYTES      0x6b
#define UEFI_VARIABLE_ATTRIBUTES            7       // NV | BS | RT

#define ANTI_THEFT_GUID_BYTES               16
#define FFU_OPTIONS_TEXT_BYTES              0x400
#define FFU_OPTION_WRITE_NVI_FULL           1
#define MANUFACTURING_DATA_BYTES            500

//
// Channel status for a missing UEFI variable: 100000 plus the low word of
// STATUS_VARIABLE_NOT_FOUND (0xC0000100).
//
#define STATUS_UEFI_VARIABLE_NOT_FOUND      100256

namespace npetsec {

//
// Each context owns its log name and borrows the native-width channel.
//
struct AntiTheft {
    LogContext log;
    Channel *channel;

    explicit AntiTheft(Channel *transport) : log("AnTh"), channel(transport) {}
    ~AntiTheft() {}
};

struct FfuConfig {
    LogContext log;
    Channel *channel;

    explicit FfuConfig(Channel *transport) : log("FfuConfig"), channel(transport) {}
    ~FfuConfig() {}
};

struct ProductionMode {
    LogContext log;
    Channel *channel;

    explicit ProductionMode(Channel *transport) : log("Mode"), channel(transport) {}
    ~ProductionMode() {}
};

static uint32_t word(const void *buffer)
{
    uint32_t value;

    memcpy(&value, buffer, sizeof(value));
    return value;
}

//
// Builds a UEFI read request.
//

static void make_query(
    unsigned char (&request)[100],
    const wchar_t *name,
    const unsigned char (&guid)[16],
    uint32_t capacity)
{
    static_assert(sizeof(wchar_t) == 2, "Windows UTF-16 wire name");

    //
    // The checked original leaves unused name bytes as 0xcc, not zero
    // padding.
    //
    memset(request, 0xcc, sizeof(request));
    wcscpy_s(reinterpret_cast<wchar_t *>(request), UEFI_NAME_CHARS, name);
    memcpy(request + UEFI_REQUEST_GUID_OFFSET, guid, sizeof(guid));
    memcpy(request + UEFI_REQUEST_SIZE_OFFSET, &capacity, sizeof(capacity));
}

//
// Original 0x0d27c: reads the 16-byte ANTI_THEFT_ENABLED variable.
//
static void read_anti_theft_guid(AntiTheft *self, void *guid)
{
    static const unsigned char variable_guid[16] = {
        0x35,0x72,0x59,0x1a,0x78,0x63,0x10,0x49,
        0x9f,0x8b,0x72,0x0f,0xee,0x93,0x57,0xa3
    };
    unsigned char request[UEFI_READ_REQUEST_BYTES];
    make_query(request, L"ANTI_THEFT_ENABLED", variable_guid, ANTI_THEFT_GUID_BYTES);

    std::unique_ptr<unsigned char[]> response(new unsigned char[ANTI_THEFT_GUID_BYTES + UEFI_READ_REPLY_EXTRA_BYTES]);
    self->channel->vtable->execute(self->channel,
                                   DRIVER_COMMAND_UEFI_READ,
                                   request,
                                   UEFI_READ_REQUEST_BYTES,
                                   response.get(),
                                   ANTI_THEFT_GUID_BYTES + UEFI_READ_REPLY_EXTRA_BYTES);

    if (word(response.get()) != ANTI_THEFT_GUID_BYTES) {
        throw Error(20002, "Unexpected anti-theft UEFI GUID size.");
    }

    memcpy_s(guid, ANTI_THEFT_GUID_BYTES, response.get() + UEFI_READ_REPLY_DATA_OFFSET, ANTI_THEFT_GUID_BYTES);
}

//
// Original 0x0d1f0: only "variable not found" reports absent.
//
static uint32_t anti_theft_variable_exists(AntiTheft *self)
{
    unsigned char guid[ANTI_THEFT_GUID_BYTES];

    try {
        read_anti_theft_guid(self, guid);
    } catch (const Error &error) {
        //
        // All other errors, including a bad returned size, conservatively
        // mean present.
        //
        return error.code == STATUS_UEFI_VARIABLE_NOT_FOUND ? 0 : 1;
    } catch (...) {
        return 1;
    }

    return 1;
}

//
// Original 0x130b0: reads FfuConfigurationOptions as a NUL-terminated
// string truncated to capacity - 1.
//
static void ffu_read_options_text(FfuConfig *self, char *output, uint32_t capacity)
{
    static const unsigned char variable_guid[16] = {
        0x69,0x6b,0x6f,0x4e,0x47,0x61,0x49,0x55,
        0x44,0x47,0x65,0x6e,0x65,0x72,0x69,0x63
    };
    unsigned char request[UEFI_READ_REQUEST_BYTES];
    make_query(request, L"FfuConfigurationOptions", variable_guid, capacity);

    std::unique_ptr<unsigned char[]> response(new unsigned char[capacity + UEFI_READ_REPLY_EXTRA_BYTES]);

    try {
        self->channel->vtable->execute(self->channel,
                                       DRIVER_COMMAND_UEFI_READ,
                                       request,
                                       UEFI_READ_REQUEST_BYTES,
                                       response.get(),
                                       capacity + UEFI_READ_REPLY_EXTRA_BYTES);
    } catch (const Error &) {

        //
        // The original typed catch clears only the returned count, then
        // resumes copying.
        //
        uint32_t zero = 0;
        memcpy(response.get(), &zero, sizeof(zero));
    }

    uint32_t count = word(response.get());
    if (count >= capacity) {
        count = capacity - 1;
    }

    memcpy_s(output, capacity, response.get() + UEFI_READ_REPLY_DATA_OFFSET, capacity);
    output[count] = '\0';
}

//
// Original 0x13028: option bit 1 = "WriteNvi: Full".
//
static uint32_t ffu_get_options(FfuConfig *self)
{
    char options[1024];

    ffu_read_options_text(self, options, sizeof(options));
    return strstr(options, "WriteNvi: Full") ? FFU_OPTION_WRITE_NVI_FULL : 0;
}

//
// Original 0x12e04: rewrite "FfuConfigurationOptions" without the cleared
// options.  The option text is built in an uninitialized 0x400-byte stack
// buffer: with "WriteNvi: Full," kept, its trailing comma is cut; with
// nothing kept, the original's strlen runs past the buffer through the
// 0xCC-filled slot behind it and stops at the low byte of the (zero) option
// word, so 0x404 bytes of 0xCC plus a NUL are written.  Both are reproduced.
//
static void ffu_clear_options(FfuConfig *self, uint32_t clear)
{
    static const unsigned char variable_guid[16] = {
        0x69,0x6b,0x6f,0x4e,0x47,0x61,0x49,0x55,
        0x44,0x47,0x65,0x6e,0x65,0x72,0x69,0x63
    };
    static const char write_nvi[] = "WriteNvi: Full,";
    const uint32_t options = ffu_get_options(self) & ~clear;

    //
    // text[0x400..0x403]: the stack slot after the buffer; text[0x404..]:
    // the option word.
    //

    char text[0x400 + 8];
    memset(text, 0xcc, sizeof(text));
    memcpy(text + 0x404, &options, sizeof(options));

    char *cursor = text;
    uint32_t remaining = FFU_OPTIONS_TEXT_BYTES;

    if (options & FFU_OPTION_WRITE_NVI_FULL) {
        const size_t length = strlen(write_nvi);
        strcpy_s(cursor, remaining, write_nvi);
        remaining -= static_cast<uint32_t>(length);
        cursor += length;
    }

    if (remaining < FFU_OPTIONS_TEXT_BYTES) {
        text[strlen(text) - 1] = '\0';
    }

    const uint32_t value_size = static_cast<uint32_t>(strlen(text)) + 1;
    const uint32_t request_size = value_size + UEFI_WRITE_REQUEST_EXTRA_BYTES;
    std::unique_ptr<unsigned char[]> request(new unsigned char[request_size]);

    wcscpy_s(reinterpret_cast<wchar_t *>(request.get()), UEFI_NAME_CHARS, L"FfuConfigurationOptions");
    memcpy(request.get() + UEFI_REQUEST_GUID_OFFSET, variable_guid, sizeof(variable_guid));

    const uint32_t attributes = UEFI_VARIABLE_ATTRIBUTES;
    memcpy(request.get() + UEFI_REQUEST_SIZE_OFFSET, &value_size, sizeof(value_size));
    memcpy(request.get() + UEFI_REQUEST_ATTRIBUTES_OFFSET, &attributes, sizeof(attributes));
    memcpy_s(request.get() + UEFI_REQUEST_DATA_OFFSET, value_size, text, value_size);

    self->channel->vtable->execute(self->channel, DRIVER_COMMAND_UEFI_WRITE, request.get(), request_size, 0, 0);
}

//
// Original 0x14a04: production-done / SuperDongle-enabled state.
//
uint32_t is_production_done(Channel *channel)
{
    unsigned char state = 0xcc;

    try {
        channel->vtable->execute(channel, DRIVER_COMMAND_SD_ENABLED, 0, 0, &state, 1);
    } catch (const Error &) {

        //
        // This is the original fail-closed "assuming burned" path, not
        // transport success.
        //
        return 1;
    }

    return state != 0 ? 1 : 0;
}

}

using namespace npetsec;

//
// Original 0x1531d.
//
extern "C" NPETSEC_STATUS NPETSEC_AntiTheftUefiVarExists(uint32_t *exists)
{
    return boundary([&]() {
        enter_export("NPETSEC_AntiTheftUefiVarExists");

        if (!exists) {
            throw Error(10001, "exists is NULL.");
        }

        AntiTheft context(g_channel);
        *exists = anti_theft_variable_exists(&context);
    });
}

//
// Original 0x1ee15.
//
extern "C" NPETSEC_STATUS NPETSEC_GetFfuConfigOptions(uint32_t *options)
{
    return boundary([&]() {
        enter_export("NPETSEC_GetFfuConfigOptions");
        FfuConfig context(g_channel);
        *options = ffu_get_options(&context);
    });
}

//
// Original 0x1ed39.
//
extern "C" NPETSEC_STATUS NPETSEC_ClearFfuConfigOptions(uint32_t options)
{
    return boundary([&]() {
        enter_export("NPETSEC_ClearFfuConfigOptions");
        FfuConfig context(g_channel);
        ffu_clear_options(&context, options);
    });
}

//
// Original 0x186bd.
//
extern "C" NPETSEC_STATUS NPETSEC_IsProductionDone(uint32_t *state)
{
    return boundary([&]() {
        enter_export("NPETSEC_IsProductionDone");

        if (!state) {
            throw Error(30002, "state is null.");
        }

        ProductionMode context(g_channel);
        *state = is_production_done(context.channel);
    });
}

//
// Original 0x167bd.
//
extern "C" NPETSEC_STATUS NPETSEC_ReadManufacturingData(uint8_t data[500])
{
    return boundary([&]() {
        enter_export("NPETSEC_ReadManufacturingData");
        static const unsigned char guid[16] = {
            0x69,0x6b,0x6f,0x4e,0x47,0x61,0x49,0x55,
            0x44,0x47,0x65,0x6e,0x65,0x72,0x69,0x63
        };

        unsigned char request[UEFI_READ_REQUEST_BYTES];
        make_query(request, L"ManufacturingState", guid, MANUFACTURING_DATA_BYTES);

        std::unique_ptr<unsigned char[]> response(new unsigned char[MANUFACTURING_DATA_BYTES + UEFI_READ_REPLY_EXTRA_BYTES]);
        Channel *channel = g_channel;
        channel->vtable->execute(channel,
                                 DRIVER_COMMAND_UEFI_READ,
                                 request,
                                 UEFI_READ_REQUEST_BYTES,
                                 response.get(),
                                 MANUFACTURING_DATA_BYTES + UEFI_READ_REPLY_EXTRA_BYTES);

        if (word(response.get()) != MANUFACTURING_DATA_BYTES) {
            throw Error(20002, "Manufacturing data content size not 500 bytes.");
        }

        //
        // No public null check or secure-copy return check exists in the
        // original.
        //
        memcpy_s(data, MANUFACTURING_DATA_BYTES, response.get() + UEFI_READ_REPLY_DATA_OFFSET, MANUFACTURING_DATA_BYTES);
    });
}

//
// Original 0x1fc91.
//
extern "C" NPETSEC_STATUS NPETSEC_WriteManufacturingData(const uint8_t data[500])
{
    return boundary([&]() {
        enter_export("NPETSEC_WriteManufacturingData");
        static const unsigned char guid[16] = {
            0x69,0x6b,0x6f,0x4e,0x47,0x61,0x49,0x55,
            0x44,0x47,0x65,0x6e,0x65,0x72,0x69,0x63
        };

        std::unique_ptr<unsigned char[]> request(new unsigned char[MANUFACTURING_DATA_BYTES + UEFI_WRITE_REQUEST_EXTRA_BYTES]);
        wcscpy_s(reinterpret_cast<wchar_t *>(request.get()), UEFI_NAME_CHARS, L"ManufacturingState");
        memcpy(request.get() + UEFI_REQUEST_GUID_OFFSET, guid, sizeof(guid));

        const uint32_t bytes = MANUFACTURING_DATA_BYTES, attributes = UEFI_VARIABLE_ATTRIBUTES;
        memcpy(request.get() + UEFI_REQUEST_SIZE_OFFSET, &bytes, sizeof(bytes));
        memcpy(request.get() + UEFI_REQUEST_ATTRIBUTES_OFFSET, &attributes, sizeof(attributes));
        memcpy_s(request.get() + UEFI_REQUEST_DATA_OFFSET, MANUFACTURING_DATA_BYTES, data, MANUFACTURING_DATA_BYTES);

        //
        // Unused heap name bytes and the three trailing bytes stay
        // uninitialized.
        //
        Channel *channel = g_channel;
        channel->vtable->execute(channel,
                                 DRIVER_COMMAND_UEFI_WRITE,
                                 request.get(),
                                 MANUFACTURING_DATA_BYTES + UEFI_WRITE_REQUEST_EXTRA_BYTES,
                                 0,
                                 0);
    });
}
