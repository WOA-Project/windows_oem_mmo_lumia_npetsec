//
// SuperDongle (service dongle authentication tunnel) exports.
//
// Original object: {LogContext "SuperDongle", borrowed channel}.  Responses
// handed to callers are new[] allocations released through
// NPETSEC_SuperDongleReleaseResponse.
//

#include "ased_internal.h"
#include "dpp_internal.h"
#include "lifecycle_internal.h"
#include <memory>
#include <stdio.h>
#include <string.h>

#define DRIVER_COMMAND_SD_AUTH_INIT         0x16
#define DRIVER_COMMAND_SD_AUTHENTICATE      0x17
#define DRIVER_COMMAND_SD_VERIFY            0x18
#define DRIVER_COMMAND_SD_STATUS            0x19
#define DRIVER_COMMAND_SD_CLOSE_TUNNEL      0x27
#define DRIVER_COMMAND_AUTH_WINDOW          0x38
#define DRIVER_COMMAND_SD_SET_KEYS          0x40

#define SD_STATUS_REPLY_BYTES               1
#define SD_AUTH_INIT_REPLY_BYTES            40
#define SD_VERIFY_REQUEST_BYTES             24
#define SD_VERIFY_REPLY_BYTES               1
#define SD_AUTHENTICATE_INPUT_BYTES         24
#define SD_AUTHENTICATE_REPLY_BYTES         24
#define SUPERDONGLE_ASED_KEYS               0x60
#define SD_AUTHENTICATE_REQUEST_BYTES       (SD_AUTHENTICATE_INPUT_BYTES + SUPERDONGLE_ASED_KEYS)

#define SD_KEYS_DPP_PATH                    "\\MMO\\CERTS\\superdongle_ased.bin"
#define SD_KEYS_DPP_LEGACY_PATH             "\\MMO\\superdongle_ased.bin"

namespace npetsec {

struct SuperDongle {
    LogContext log;
    Channel *channel;

    explicit SuperDongle(Channel *transport) : log("SuperDongle"), channel(transport) {}
    ~SuperDongle() {}
};

static void execute(SuperDongle *self, uint32_t command, const void *input,
                    uint32_t bytes, void *output, uint32_t capacity)
{
    self->channel->vtable->execute(self->channel, command, input, bytes, output, capacity);
}

static Error request_error(const Error &error, const char *format)
{
    return Error(error.code, (std::string(format) + error.message).c_str());
}

//
// Original 0x2ea04: the status byte doubles as the session timeout.
//
static uint8_t superdongle_session_timeout(SuperDongle *self)
{
    uint8_t response = 0xcc;

    execute(self, DRIVER_COMMAND_SD_STATUS, 0, 0, &response, SD_STATUS_REPLY_BYTES);
    return response;
}

//
// Original 0x2eaf0.
//
static void superdongle_close_tunnel(SuperDongle *self)
{
    execute(self, DRIVER_COMMAND_SD_CLOSE_TUNNEL, 0, 0, 0, 0);
}

//
// Original 0x2eac8.
//
static void superdongle_release_response(void *response)
{
    delete[] static_cast<unsigned char *>(response);
}

//
// Original 0x2eba8.
//
static void *superdongle_status(SuperDongle *self, uint32_t *bytes)
{
    *bytes = SD_STATUS_REPLY_BYTES;
    unsigned char *response = new unsigned char[*bytes];

    try {
        execute(self, DRIVER_COMMAND_SD_STATUS, 0, 0, response, *bytes);
    } catch (const Error &error) {
        delete[] response;
        throw Error(error.code, ("Super dongle status request failed: " + error.message + ".").c_str());
    }

    return response;
}

//
// Original 0x2f168.
//
static void *superdongle_auth_init(SuperDongle *self, uint32_t *bytes)
{
    *bytes = SD_AUTH_INIT_REPLY_BYTES;
    unsigned char *response = new unsigned char[*bytes];

    try {
        execute(self, DRIVER_COMMAND_SD_AUTH_INIT, 0, 0, response, *bytes);
    } catch (const Error &error) {
        delete[] response;
        throw request_error(error, "Super dongle auth init request failed: ");
    }

    return response;
}

//
// Original 0x2ec8c.  Quirk: the response is allocated before the size
// check and leaks when the request size is wrong.
//
static void *superdongle_verify(
    SuperDongle *self, const void *input, uint32_t input_bytes, uint32_t *bytes)
{
    *bytes = SD_VERIFY_REPLY_BYTES;
    unsigned char *response = new unsigned char[*bytes];

    if (input_bytes != SD_VERIFY_REQUEST_BYTES) {
        char message[100];
        sprintf_s(message, "SuperDongle verify request size mismatch (%d bytes).", input_bytes);
        throw Error(30002, message);
    }

    unsigned char request[SD_VERIFY_REQUEST_BYTES];
    memcpy_s(request, sizeof(request), input, input_bytes);

    try {
        execute(self, DRIVER_COMMAND_SD_VERIFY, request, sizeof(request), response, *bytes);
    } catch (const Error &error) {
        delete[] response;
        throw Error(error.code, ("Super dongle verify request failed: " + error.message + ".").c_str());
    }

    //
    // The later mode/window query is outside the typed catch and is not an
    // approval gate.
    //
    LogContext mode("Mode");
    unsigned char window[8];

    memset(window, 0xcc, sizeof(window));
    execute(self, DRIVER_COMMAND_AUTH_WINDOW, 0, 0, window, sizeof(window));

    return response;
}

//
// Original 0x2ee28.  The provisioned 96-byte keys are read from DPP (new
// path first, then the legacy path) and appended to the 24-byte request.
// As with verify, the response is allocated before the input size check.
//
static void *superdongle_authenticate(
    SuperDongle *self, const void *input, uint32_t input_bytes, uint32_t *bytes)
{
    LogContext dpp("Dpp");
    std::unique_ptr<unsigned char[]> primary, fallback;
    unsigned char *keys = 0;
    uint32_t key_bytes = 0;

    auto read_keys = [&](const char *name, std::unique_ptr<unsigned char[]> &allocation) {
        key_bytes = dpp_file_size(self->channel, name);
        allocation.reset(new unsigned char[key_bytes]);
        keys = allocation.get();
        dpp_read_file(self->channel, name, 0, keys, key_bytes);
    };

    try {
        read_keys(SD_KEYS_DPP_PATH, primary);
    } catch (...) {
        try {
            read_keys(SD_KEYS_DPP_LEGACY_PATH, fallback);
        } catch (...) {
            throw Error(30003, "Superdongle provisioned keys ased data reading failed, not provisioned?");
        }
    }

    if (key_bytes != SUPERDONGLE_ASED_KEYS) {
        char message[120];
        sprintf_s(message, "Superdongle provisioned keys ased data length mismatch (%d bytes).", key_bytes);
        throw Error(30002, message);
    }

    *bytes = SD_AUTHENTICATE_REPLY_BYTES;
    unsigned char *response = new unsigned char[*bytes];

    if (input_bytes != SD_AUTHENTICATE_INPUT_BYTES) {
        char message[120];
        sprintf_s(message, "Superdongle authenticate request data length mismatch (%d bytes).", input_bytes);
        throw Error(30002, message);
    }

    unsigned char request[SD_AUTHENTICATE_REQUEST_BYTES];
    memcpy_s(request, sizeof(request), input, input_bytes);
    memcpy_s(request + SD_AUTHENTICATE_INPUT_BYTES, SUPERDONGLE_ASED_KEYS, keys, key_bytes);

    try {
        execute(self, DRIVER_COMMAND_SD_AUTHENTICATE, request, sizeof(request), response, *bytes);
    } catch (const Error &error) {
        delete[] response;
        throw Error(error.code, ("Super dongle authenticate request failed: " + error.message + ".").c_str());
    }

    return response;
}

//
// Original 0x2f24c: SuperDongle keys ASED payload (exactly 0x60 bytes),
// validated by the driver (command 0x40) and stored in the DPP.
//
void superdongle_store_ased(Channel *channel, const void *payload, uint32_t length)
{
    SuperDongle context(channel);

    if (length != SUPERDONGLE_ASED_KEYS) {
        char message[100];
        sprintf_s(message,
                  "Superdongle keys ased data length mismatch (%d bytes).",
                  static_cast<int32_t>(length));
        throw Error(30002, message);
    }

    unsigned char keys[SUPERDONGLE_ASED_KEYS];
    memcpy_s(keys, sizeof(keys), payload, SUPERDONGLE_ASED_KEYS);
    execute(&context, DRIVER_COMMAND_SD_SET_KEYS, keys, sizeof(keys), 0, 0);

    LogContext dpp("Dpp");
    dpp_write(channel, SD_KEYS_DPP_PATH, payload, SUPERDONGLE_ASED_KEYS, DppWriteReplace);
}

}

using namespace npetsec;

//
// Original 0x18ad5.
//
extern "C" NPETSEC_STATUS NPETSEC_SuperDongleGetSessionTimeout(uint32_t *timeout)
{
    return boundary([&]() {
        enter_export("NPETSEC_SuperDongleGetSessionTimeout");

        if (!timeout)
            throw Error(30002, "timeout is null.");

        SuperDongle context(g_channel);
        *timeout = superdongle_session_timeout(&context);
    });
}

//
// Original 0x18be1.
//
extern "C" NPETSEC_STATUS NPETSEC_SuperDongleCloseTunnel(void)
{
    return boundary([&]() {
        enter_export("NPETSEC_SuperDongleCloseTunnel");

        SuperDongle context(g_channel);
        superdongle_close_tunnel(&context);
    });
}

//
// Original 0x18cb5.
//
extern "C" NPETSEC_STATUS NPETSEC_SuperDongleReleaseResponse(void *response)
{
    return boundary([&]() {
        enter_export("NPETSEC_SuperDongleReleaseResponse");

        if (!response)
            throw Error(30002, "response is null.");

        SuperDongle context(g_channel);
        superdongle_release_response(response);
    });
}

//
// Original 0x18db5.
//
extern "C" NPETSEC_STATUS NPETSEC_SuperDongleStatus(void **response, uint32_t *bytes)
{
    return boundary([&]() {
        enter_export("NPETSEC_SuperDongleStatus");

        if (!response)
            throw Error(30002, "response is null.");

        if (!bytes)
            throw Error(30002, "responseLength is null.");

        SuperDongle context(g_channel);
        *response = superdongle_status(&context, bytes);
    });
}

//
// Original 0x191a9.
//
extern "C" NPETSEC_STATUS NPETSEC_SuperDongleAuthInit(void **response, uint32_t *bytes)
{
    return boundary([&]() {
        enter_export("NPETSEC_SuperDongleAuthInit");

        if (!response)
            throw Error(30002, "response is null.");

        if (!bytes)
            throw Error(30002, "responseLength is null.");

        SuperDongle context(g_channel);
        *response = superdongle_auth_init(&context, bytes);
    });
}

//
// Original 0x18ee9.
//
extern "C" NPETSEC_STATUS NPETSEC_SuperDongleVerify(
    const void *request, uint32_t request_bytes, void **response, uint32_t *bytes)
{
    return boundary([&]() {
        enter_export("NPETSEC_SuperDongleVerify");

        if (!request)
            throw Error(30002, "request is null.");

        if (!response)
            throw Error(30002, "response is null.");

        if (!bytes)
            throw Error(30002, "responseLength is null.");

        SuperDongle context(g_channel);
        *response = superdongle_verify(&context, request, request_bytes, bytes);
    });
}

//
// Original 0x19049.
//
extern "C" NPETSEC_STATUS NPETSEC_SuperDongleAuthenticate(
    const void *request, uint32_t request_bytes, void **response, uint32_t *bytes)
{
    return boundary([&]() {
        enter_export("NPETSEC_SuperDongleAuthenticate");

        if (!request)
            throw Error(30002, "request is null.");

        if (!response)
            throw Error(30002, "response is null.");

        if (!bytes)
            throw Error(30002, "responseLength is null.");

        SuperDongle context(g_channel);
        *response = superdongle_authenticate(&context, request, request_bytes, bytes);
    });
}
