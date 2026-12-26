//
// PSN, chip-specific data, selftest and irreversible chip controls.
//
// The permanent burns record a persistent feature bit afterwards through
// a ProvisionedFeatures object (original constructor/destructor
// 0x37c4/0x385c).  Names are evidence-derived reconstruction labels, not
// private-PDB source names.
//

#include "production_flags.h"
#include <memory>
#include <stdio.h>
#include <string.h>

#define DRIVER_COMMAND_FUSE_WRITE           0x3
#define DRIVER_COMMAND_BURN_ROOT_KEY_HASH   0x4
#define DRIVER_COMMAND_BURN_CSD             0x6
#define DRIVER_COMMAND_READ_CSD             0x7
#define DRIVER_COMMAND_BURN_FINAL_CONFIG    0x9
#define DRIVER_COMMAND_SELFTEST             0xa
#define DRIVER_COMMAND_FUSE_READ            0x39
#define DRIVER_COMMAND_RAM_EFUSE_OP0        0x3a
#define DRIVER_COMMAND_RAM_EFUSE_OP1        0x3b

#define FUSE_ROW_PSN                        0x200
#define PSN_FIELD_BYTES                     16
#define PSN_MAX_LENGTH                      14
#define PSN_READ_REPLY_BYTES                23
#define PSN_WRITE_REQUEST_BYTES             27

#define CSD_BYTES                           340
#define CSD_VERSION0_TRIM_BYTES             20
#define CSD_BURN_BYTES                      116
#define ROOT_KEY_HASH_BYTES                 32

//
// Persistent feature bits set after each permanent burn.
//
#define FEATURE_BIT_ROOT_KEY_HASH           13
#define FEATURE_BIT_CSD                     14
#define FEATURE_BIT_EFUSE_MODE0             15
#define FEATURE_BIT_FINAL_CONFIG            16
#define FEATURE_BIT_EFUSE_MODE1             17
#define FEATURE_BIT_EFUSE_MODE2             18

enum EfuseMode : int32_t {
    EfuseMode0 = 0,                     // fuse value 4
    EfuseMode1 = 1,                     // fuse value 1
    EfuseMode2 = 2                      // fuse value 2
};

namespace npetsec {

struct ProvisionedFeatures {
    LogContext log;
    Channel *channel;

    explicit ProvisionedFeatures(Channel *transport)
        : log("ProvisionedFeatures"), channel(transport) {}

    ~ProvisionedFeatures() {}
};

static void execute(uint32_t command, const void *input, uint32_t bytes, void *output, uint32_t capacity)
{
    g_channel->vtable->execute(g_channel, command, input, bytes, output, capacity);
}

}

using namespace npetsec;

//
// Original 0x1f455.  The reply's DWORD count is ignored; byte 19 is forced
// to zero and the string at offset 4 is returned.  The message typo and
// the observed length argument are original.
//
extern "C" NPETSEC_STATUS NPETSEC_ReadPsnEfuse(char *psn, uint32_t capacity)
{
    return boundary([&]() {
        enter_export("NPETSEC_ReadPsnEfuse");

        const uint32_t request[2] = {FUSE_ROW_PSN, PSN_FIELD_BYTES};
        std::unique_ptr<unsigned char[]> response(new unsigned char[PSN_READ_REPLY_BYTES]);

        execute(DRIVER_COMMAND_FUSE_READ, request, 8, response.get(), PSN_READ_REPLY_BYTES);

        response[19] = 0;

        const char *text = reinterpret_cast<const char *>(response.get() + 4);
        const uint32_t length = static_cast<uint32_t>(strlen(text));

        if (capacity <= length) {
            char message[100];
            sprintf_s(message, "PSN does not fit into give buffer (%d chars.)", length);
            throw Error(20010, message);
        }

        strcpy_s(psn, capacity, text);
    });
}

//
// Original 0x1f5e5.  Lengths above 14 are rejected despite the message.
//
extern "C" NPETSEC_STATUS NPETSEC_WritePsnEfuse(const char *psn)
{
    return boundary([&]() {
        enter_export("NPETSEC_WritePsnEfuse");

        if (strlen(psn) > PSN_MAX_LENGTH) {
            throw Error(20010, "PSN too long, max length 15");
        }

        std::unique_ptr<unsigned char[]> request(new unsigned char[PSN_WRITE_REQUEST_BYTES]);
        const uint32_t id = FUSE_ROW_PSN, bytes = PSN_FIELD_BYTES;

        memcpy(request.get(), &id, 4);
        memcpy(request.get() + 4, &bytes, 4);
        memset(request.get() + 8, 0, PSN_FIELD_BYTES);
        strcpy_s(reinterpret_cast<char *>(request.get() + 8), PSN_FIELD_BYTES, psn);

        //
        // Exactly 27 bytes are sent; the final three heap bytes remain
        // unwritten.
        //
        execute(DRIVER_COMMAND_FUSE_WRITE, request.get(), PSN_WRITE_REQUEST_BYTES, 0, 0);
    });
}

//
// Original 0x1ec0d.
//
extern "C" NPETSEC_STATUS NPETSEC_DoRamEfuseOp(int32_t operation)
{
    return boundary([&]() {
        enter_export("NPETSEC_DoRamEfuseOp");

        if (operation != 0 && operation != 1) {
            throw Error(30002, "Invalid RAM efuse operation specified.");
        }

        execute(operation == 0 ? DRIVER_COMMAND_RAM_EFUSE_OP0 : DRIVER_COMMAND_RAM_EFUSE_OP1, 0, 0, 0, 0);
    });
}

//
// Original 0x20259.  The 340-byte allocation is published before the
// driver call; a zero version DWORD reports 320 bytes without moving the
// buffer base.
//
extern "C" NPETSEC_STATUS NPETSEC_ReadChipSpecificData(void **data, uint32_t *length)
{
    return boundary([&]() {
        LogContext context("CSD");

        try {
            enter_export("NPETSEC_ReadChipSpecificData");

            if (!data)
                throw Error(30002, "csd is null.");

            if (!length)
                throw Error(30002, "csdLength is null.");

            *data = new unsigned char[CSD_BYTES];
            *length = CSD_BYTES;

            execute(DRIVER_COMMAND_READ_CSD, 0, 0, *data, CSD_BYTES);

            uint32_t version;
            memcpy(&version, *data, 4);

            if (!version)
                *length -= CSD_VERSION0_TRIM_BYTES;

        } catch (const Error &) {

            //
            // Original typed handler 0x20372: also frees caller-provided
            // data on validation errors.
            //
            if (data && *data) {
                delete[] static_cast<unsigned char *>(*data);
                *data = 0;
            }

            if (length)
                *length = 0;

            throw;
        }

        //
        // Nonmatching exceptions (generic handler 0x203d6) retain the
        // published allocation and length.
        //
    });
}

//
// Original 0x20065.  Command 10 runs twice (selector 0, then 1) with one
// reused 0xcc-filled reply {status, four result bytes}; pass requires both
// statuses to equal 1.
//
extern "C" NPETSEC_STATUS NPETSEC_SecuritySelftest(uint8_t results[8], uint32_t *passed)
{
    return boundary([&]() {
        LogContext context("Selftest");
        enter_export("NPETSEC_SecuritySelftest");

        *passed = 0;
        memset(results, 0, 8);

        uint32_t response[2] = {0xccccccccu, 0xccccccccu};
        uint32_t selector = 0;

        execute(DRIVER_COMMAND_SELFTEST, &selector, 4, response, 8);
        *passed = response[0] == 1 ? 1 : 0;
        memcpy(results, response + 1, 4);

        selector = 1;
        execute(DRIVER_COMMAND_SELFTEST, &selector, 4, response, 8);
        *passed &= response[0] == 1 ? 1u : 0u;
        memcpy(results + 4, response + 1, 4);
    });
}

//
// Original 0x20425.
//
extern "C" NPETSEC_STATUS NPETSEC_PermanentlyBurnFinalConfig(void)
{
    return boundary([&]() {
        LogContext context("FinalConfig");
        enter_export("NPETSEC_PermanentlyBurnFinalConfig");

        execute(DRIVER_COMMAND_BURN_FINAL_CONFIG, 0, 0, 0, 0);

        ProvisionedFeatures features(g_channel);
        set_feature_bit(features.channel, FEATURE_BIT_FINAL_CONFIG);
    });
}

//
// Original 0x20549.  The 12-byte request's last DWORD is the checked
// image's 0xcc fill.
//
extern "C" NPETSEC_STATUS NPETSEC_PermanentlyBurnEfuseMode(int32_t mode)
{
    return boundary([&]() {
        LogContext context("EfuseMode");
        enter_export("NPETSEC_PermanentlyBurnEfuseMode");

        uint32_t value, bit;

        switch (mode) {
        case EfuseMode0: value = 4; bit = FEATURE_BIT_EFUSE_MODE0; break;
        case EfuseMode1: value = 1; bit = FEATURE_BIT_EFUSE_MODE1; break;
        case EfuseMode2: value = 2; bit = FEATURE_BIT_EFUSE_MODE2; break;
        default: throw Error(30002, "Unknown efuse mode requested.");
        }

        const uint32_t request[3] = {value, 0, 0xccccccccu};
        execute(DRIVER_COMMAND_FUSE_WRITE, request, sizeof(request), 0, 0);

        ProvisionedFeatures features(g_channel);
        set_feature_bit(features.channel, bit);
    });
}

//
// Original 0x206f1.
//
extern "C" NPETSEC_STATUS NPETSEC_PermanentlyBurnChipSpecificData(
    const void *data, uint32_t bytes)
{
    return boundary([&]() {
        LogContext context("CSD");
        enter_export("NPETSEC_PermanentlyBurnChipSpecificData");

        if (bytes > CSD_BURN_BYTES)
            throw Error(30002, "Chip specific data too long");

        unsigned char request[CSD_BURN_BYTES] = {};
        memcpy_s(request, sizeof(request), data, bytes);
        execute(DRIVER_COMMAND_BURN_CSD, request, sizeof(request), 0, 0);

        ProvisionedFeatures features(g_channel);
        set_feature_bit(features.channel, FEATURE_BIT_CSD);
    });
}

//
// Original 0x2088d.  Request: zero DWORD followed by the 32-byte hash.
//
extern "C" NPETSEC_STATUS NPETSEC_PermanentlyBurnRootKeyHash(
    const void *data, uint32_t bytes)
{
    return boundary([&]() {
        LogContext context("RKH");
        enter_export("NPETSEC_PermanentlyBurnRootKeyHash");

        if (bytes != ROOT_KEY_HASH_BYTES)
            throw Error(30002, "Unsupported length of root key hash.");

        unsigned char request[4 + ROOT_KEY_HASH_BYTES] = {};
        memcpy_s(request + 4, ROOT_KEY_HASH_BYTES, data, bytes);
        execute(DRIVER_COMMAND_BURN_ROOT_KEY_HASH, request, sizeof(request), 0, 0);

        ProvisionedFeatures features(g_channel);
        set_feature_bit(features.channel, FEATURE_BIT_ROOT_KEY_HASH);
    });
}
