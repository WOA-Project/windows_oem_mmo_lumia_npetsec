//
// otp.cpp
//
// One-time-programmable (efuse) queries: device variant, chip serial
// number, chip/feature/JTAG identifiers, public identifier, ASIC id, secure
// software version and the SecFea efuse mask.
//

#include "recovery_internal.h"

#include <memory>
#include <stdio.h>
#include <string.h>

namespace npetsec {

//
// Driver commands of the OTP queries.
//

#define DRIVER_COMMAND_PUBLIC_ID      0x08
#define DRIVER_COMMAND_SECFEA_SIZE    0x32
#define DRIVER_COMMAND_SECFEA         0x33
#define DRIVER_COMMAND_SW_VERSION     0x36
#define DRIVER_COMMAND_READ_FUSE      0x39
#define DRIVER_COMMAND_SET_VARIANT    0x42

//
// Fuse rows read with command 0x39 as {DWORD row, DWORD byte count}; the
// reply is {DWORD byte count, value}.
//

#define FUSE_ROW_CHIP_SERIAL 0x40
#define FUSE_ROW_CHIP_ID     0x2000
#define FUSE_ROW_JTAG_ID     0x4000
#define FUSE_ROW_FEATURE_ID  0x8000

#define DEVICE_VARIANT_SPRINT     0
#define DEVICE_VARIANT_FUSE_ID    8
#define DEVICE_VARIANT_SPRINT_BIT 0x01

#define SECFEA_SECURE_BOOT 0x80

#define PUBLIC_ID_SIZE  20
#define SW_VERSION_REPLY_SIZE   148
#define SW_VERSION_OFFSET       20
#define SW_VERSION_LENGTH       128

//
// Original object 0x3788/0x3800: {LogContext "Otp", borrowed channel}.
//

struct Otp {
    LogContext log;
    Channel *channel;
    explicit Otp(Channel *transport) : log("Otp"), channel(transport) {}
    ~Otp() {}
};

static_assert(offsetof(Otp, channel) == sizeof(void *), "native borrowed OTP channel");

static uint32_t word(const void *p)
{
    uint32_t value;

    memcpy(&value, p, 4);
    return value;
}

//
// otp_get_secfea_size - SecFea efuse mask size (original 0x1002293c).  An
// unanswered reply keeps the checked image's 0xCC stack fill.
//

static uint32_t otp_get_secfea_size(Otp *self)
{
    uint32_t size = 0xccccccccu;

    self->channel->vtable->execute(self->channel, DRIVER_COMMAND_SECFEA_SIZE, 0, 0, &size, 4);
    return size;
}

//
// otp_get_secfea_mask - SecFea efuse mask (original 0x10022868).  The 12-byte
// reply is {DWORD length, bytes}; the copy is bounded by the caller's
// capacity and the reply length is returned.  Bytes the device leaves
// untouched keep the checked image's 0xCC fill.
//

static void otp_get_secfea_mask(Otp *self, void *output, uint32_t *size)
{
    unsigned char response[12];

    memset(response, 0xcc, sizeof(response));
    self->channel->vtable->execute(self->channel, DRIVER_COMMAND_SECFEA, 0, 0, response,
                                   sizeof(response));

    memcpy_s(output, *size, response + 4, word(response));
    *size = word(response);
}

//
// is_secure_boot_enabled - secure boot state, bit 7 of the first SecFea byte
// (original 0x10022b00).  A zero-length SecFea mask counts as not enabled
// ("Zero SecFea mask.").  Callers construct their own Otp object first; it
// carries no state.
//

uint32_t is_secure_boot_enabled(Channel *channel)
{
    Otp otp(channel);
    uint32_t size = otp_get_secfea_size(&otp);

    if (size == 0) {
        return 0;
    }

    std::unique_ptr<unsigned char[]> data(new unsigned char[size]);
    otp_get_secfea_mask(&otp, data.get(), &size);
    return (data[0] & SECFEA_SECURE_BOOT) != 0;
}

//
// otp_get_device_variant - device variant query (original 0x1002226c).  Unknown
// identifiers still perform both SecFea queries; the Sprint bit is bit 0
// of the third byte and only requires three bytes.
//

static uint32_t otp_get_device_variant(Otp *self, int32_t identifier)
{
    uint32_t size = otp_get_secfea_size(self);
    std::unique_ptr<unsigned char[]> data(new unsigned char[size]);

    otp_get_secfea_mask(self, data.get(), &size);
    return identifier == DEVICE_VARIANT_SPRINT && size >= 3 ? (data[2] & DEVICE_VARIANT_SPRINT_BIT)
                                                            : 0;
}

//
// otp_set_device_variant - set the device variant fuse (original 0x1002237c).  The
// 12-byte request {DWORD 8, DWORD 1, BYTE enabled} sends its three
// trailing bytes as the checked image's 0xCC fill.
//

static void otp_set_device_variant(Otp *self, int32_t identifier, int32_t enabled)
{
    if (identifier != DEVICE_VARIANT_SPRINT) {
        char text[100];

        sprintf_s(text, "Unsupported device variant specified: %d", identifier);
        throw Error(30002, text);
    }

    unsigned char request[12];
    uint32_t id = DEVICE_VARIANT_FUSE_ID;
    uint32_t bytes = 1;

    memset(request, 0xcc, sizeof(request));
    memcpy(request, &id, 4);
    memcpy(request + 4, &bytes, 4);
    request[8] = enabled != 0 ? 1 : 0;
    self->channel->vtable->execute(self->channel, DRIVER_COMMAND_SET_VARIANT, request,
                                   sizeof(request), 0, 0);
}

//
// otp_get_chip_serial - chip serial number (original 0x10022644).
//

static uint32_t otp_get_chip_serial(Otp *self)
{
    const uint32_t request[2] = {FUSE_ROW_CHIP_SERIAL, 4};
    std::unique_ptr<unsigned char[]> response(new unsigned char[11]);

    self->channel->vtable->execute(self->channel, DRIVER_COMMAND_READ_FUSE, request, 8,
                                   response.get(), 11);
    if (word(response.get()) != 4) {
        throw Error(10001, "Incorrect return buffer size in the chip serial number read result.");
    }

    return word(response.get() + 4);
}

//
// otp_get_chip_id - chip id (original 0x1002275c).
//

static uint16_t otp_get_chip_id(Otp *self)
{
    const uint32_t request[2] = {FUSE_ROW_CHIP_ID, 2};
    std::unique_ptr<unsigned char[]> response(new unsigned char[9]);

    self->channel->vtable->execute(self->channel, DRIVER_COMMAND_READ_FUSE, request, 8,
                                   response.get(), 9);
    if (word(response.get()) != 2) {
        throw Error(10001, "Incorrect return buffer size in the chip id read result.");
    }

    uint16_t value;

    memcpy(&value, response.get() + 4, 2);
    return value;
}

//
// otp_get_feature_id - feature id (original 0x1002242c).
//

static uint8_t otp_get_feature_id(Otp *self)
{
    const uint32_t request[2] = {FUSE_ROW_FEATURE_ID, 1};
    std::unique_ptr<unsigned char[]> response(new unsigned char[8]);

    self->channel->vtable->execute(self->channel, DRIVER_COMMAND_READ_FUSE, request, 8,
                                   response.get(), 8);
    if (word(response.get()) != 1) {
        throw Error(10001, "Incorrect return buffer size in the feature id read result.");
    }

    return response[4];
}

//
// otp_get_jtag_id - JTAG id (original 0x1002252c).
//

static uint32_t otp_get_jtag_id(Otp *self)
{
    const uint32_t request[2] = {FUSE_ROW_JTAG_ID, 4};
    std::unique_ptr<unsigned char[]> response(new unsigned char[11]);

    self->channel->vtable->execute(self->channel, DRIVER_COMMAND_READ_FUSE, request, 8,
                                   response.get(), 11);
    if (word(response.get()) != 4) {
        throw Error(10001, "Incorrect return buffer size in the jtag id read result.");
    }

    return word(response.get() + 4);
}

//
// otp_get_public_id - 20-byte public identifier (original 0x100229fc).  A
// transport error is rethrown with its code as "Unable to get public id".
//

static void otp_get_public_id(Otp *self, void *identifier)
{
    unsigned char response[PUBLIC_ID_SIZE];

    memset(response, 0xcc, sizeof(response));

    try {
        self->channel->vtable->execute(self->channel, DRIVER_COMMAND_PUBLIC_ID, 0, 0, response,
                                       sizeof(response));
        memcpy_s(identifier, sizeof(response), response, sizeof(response));
    } catch (TransportErrorCode error) {
        char text[100];
        const int32_t code = static_cast<int32_t>(error);

        sprintf_s(text, "Unable to get public id (%d)", code);
        throw Error(code, text);
    }
}

}

using namespace npetsec;

extern "C" NPETSEC_STATUS NPETSEC_IsDeviceVariant(int32_t identifier, uint32_t *present)
{
    return boundary([&]() {
        enter_export("NPETSEC_IsDeviceVariant");
        Otp context(g_channel);
        *present = otp_get_device_variant(&context, identifier);
    });
}

extern "C" NPETSEC_STATUS NPETSEC_SetDeviceVariant(int32_t identifier, int32_t enabled)
{
    return boundary([&]() {
        enter_export("NPETSEC_SetDeviceVariant");
        Otp context(g_channel);
        otp_set_device_variant(&context, identifier, enabled);
    });
}

extern "C" NPETSEC_STATUS NPETSEC_ReadChipSerialNumber(uint32_t *number)
{
    return boundary([&]() {
        enter_export("NPETSEC_ReadChipSerialNumber");
        if (!number) {
            throw Error(30002, "*chipSerialNumber is null.");
        }

        Otp context(g_channel);
        *number = otp_get_chip_serial(&context);
    });
}

extern "C" NPETSEC_STATUS NPETSEC_ReadChipId(uint16_t *identifier)
{
    return boundary([&]() {
        enter_export("NPETSEC_ReadChipId");
        if (!identifier) {
            throw Error(30002, "*chipId is null.");
        }

        Otp context(g_channel);
        *identifier = otp_get_chip_id(&context);
    });
}

//
// NPETSEC_GetAsicIdValue: the first DWORD of the software version reply
// maps to an ASIC index (0xc0000 and 0xd0000 are swapped, as in the
// original).  The output pointer is the original's saved r0; the stack
// cookie setup only makes the decompiler show a phantom argument.
//

extern "C" NPETSEC_STATUS NPETSEC_GetAsicIdValue(uint32_t *identifier)
{
    return boundary([&]() {
        enter_export("NPETSEC_GetAsicIdValue");
        if (!identifier) {
            throw Error(30002, "asicId is null.");
        }

        unsigned char response[SW_VERSION_REPLY_SIZE];

        memset(response, 0xcc, sizeof(response));
        g_channel->vtable->execute(g_channel, DRIVER_COMMAND_SW_VERSION, 0, 0, response,
                                   sizeof(response));

        switch (word(response)) {
        case 0x50000:
            *identifier = 0;
            break;

        case 0x60000:
            *identifier = 1;
            break;

        case 0x70000:
            *identifier = 2;
            break;

        case 0x80000:
            *identifier = 3;
            break;

        case 0x90000:
            *identifier = 4;
            break;

        case 0xa0000:
            *identifier = 5;
            break;

        case 0xb0000:
            *identifier = 6;
            break;

        case 0xc0000:
            *identifier = 8;
            break;

        case 0xd0000:
            *identifier = 7;
            break;

        default:
            throw Error(30002, "asicId is unknown.");
        }
    });
}

extern "C" NPETSEC_STATUS NPETSEC_ReadFeatureId(uint8_t *identifier)
{
    return boundary([&]() {
        enter_export("NPETSEC_ReadFeatureId");
        if (!identifier) {
            throw Error(30002, "*featureId is null.");
        }

        Otp context(g_channel);
        *identifier = otp_get_feature_id(&context);
    });
}

extern "C" NPETSEC_STATUS NPETSEC_ReadJtagId(uint32_t *identifier)
{
    return boundary([&]() {
        enter_export("NPETSEC_ReadJtagId");
        if (!identifier) {
            throw Error(30002, "*jtagId is null.");
        }

        Otp context(g_channel);
        *identifier = otp_get_jtag_id(&context);
    });
}

extern "C" NPETSEC_STATUS NPETSEC_ReadPublicId(uint8_t identifier[20])
{
    return boundary([&]() {
        enter_export("NPETSEC_ReadPublicId");
        Otp context(g_channel);
        otp_get_public_id(&context, identifier);
    });
}

//
// NPETSEC_GetSecureSwVersion: all 128 version bytes are copied, including
// data after embedded NULs (original), then terminated.
//

extern "C" NPETSEC_STATUS NPETSEC_GetSecureSwVersion(char version[129])
{
    return boundary([&]() {
        enter_export("NPETSEC_GetSecureSwVersion");
        unsigned char response[SW_VERSION_REPLY_SIZE];

        memset(response, 0xcc, sizeof(response));
        g_channel->vtable->execute(g_channel, DRIVER_COMMAND_SW_VERSION, 0, 0, response,
                                   sizeof(response));

        memcpy_s(version, SW_VERSION_LENGTH + 1, response + SW_VERSION_OFFSET, SW_VERSION_LENGTH);
        version[SW_VERSION_LENGTH] = '\0';
    });
}

extern "C" NPETSEC_STATUS NPETSEC_ReadSecFea(void *data, uint32_t *length)
{
    return boundary([&]() {
        enter_export("NPETSEC_ReadSecFea");
        if (!data) {
            throw Error(30002, "secFea is null.");
        }

        if (!length) {
            throw Error(30002, "secFeaLength is null.");
        }

        Otp context(g_channel);
        uint32_t count = *length;
        otp_get_secfea_mask(&context, data, &count);
        *length = count;
    });
}

extern "C" NPETSEC_STATUS NPETSEC_ReadSecFeaSize(uint32_t *length)
{
    return boundary([&]() {
        enter_export("NPETSEC_ReadSecFeaSize");
        if (!length) {
            throw Error(30002, "secFeaLength is null.");
        }

        Otp context(g_channel);
        *length = otp_get_secfea_size(&context);
    });
}
