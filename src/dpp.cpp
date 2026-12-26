//
// DPP (device provisioning partition) item exports.
//
// Items are addressed by index into the 32-entry descriptor table
// (dpp_items.inc); writes and deletes are additionally gated by the
// per-item CAM mask table (dpp_policy.inc).
//

#include "lifecycle_internal.h"
#include "production_flags.h"
#include "dpp_internal.h"
#include <stdio.h>
#include <string.h>
#include <memory>
#include <vector>

#define DRIVER_COMMAND_DPP_WRITE            0x21
#define DRIVER_COMMAND_DPP_DELETE           0x22

#define DPP_PATH_CHARS                      150
#define DPP_PATH_BYTES                      300
#define DPP_WRITE_LENGTH_OFFSET             304
#define DPP_WRITE_DATA_OFFSET               308
#define DPP_WRITE_REQUEST_EXTRA_BYTES       311
#define DPP_ITEM_COUNT                      32

//
// Items whose replacement records a persistent feature bit.
//
enum DppItemId : int32_t {
    DppItemCustomerNviLog = 4,
    DppItemImageLabelDark = 15,
    DppItemImageLabelLight = 16,
    DppItemCoo = 20,
    DppItemImeiBarcode = 21
};

#define FEATURE_BIT_DPP_CUSTOMER_NVI        19
#define FEATURE_BIT_DPP_IMAGE_LABEL         20
#define FEATURE_BIT_DPP_IMEI_BARCODE        21
#define FEATURE_BIT_DPP_COO                 22

namespace npetsec {

//
// Original 0x12844: wide DPP path conversion with the 149-character limit.
// Only the converted characters and terminator are written.
//
static void dpp_path(const char *name, wchar_t *path, size_t capacity)
{
    if (strlen(name) > capacity - 1) {
        throw Error(30002, "Too long path name.");
    }

    swprintf_s(path, capacity, L"%hs", name);
}

//
// Original 0x126f0 (replace) / 0x1251c (append): command 0x21 request of
// 150 UTF-16 path characters, DWORD mode at 300, DWORD length at 304 and
// data at 308; the heap packet is length+311 bytes and its unwritten path
// tail is transmitted as allocated.
//
void dpp_write(Channel *channel, const char *path, const void *data, uint32_t length,
               DppWriteMode mode)
{
    const uint32_t request_bytes = length + DPP_WRITE_REQUEST_EXTRA_BYTES;
    std::unique_ptr<unsigned char[]> request(new unsigned char[request_bytes]);
    wchar_t *wide = reinterpret_cast<wchar_t *>(request.get());

    dpp_path(path, wide, DPP_PATH_CHARS);
    wide[DPP_PATH_CHARS] = static_cast<wchar_t>(mode);
    wide[DPP_PATH_CHARS + 1] = 0;
    memcpy(request.get() + DPP_WRITE_LENGTH_OFFSET, &length, 4);
    memcpy_s(request.get() + DPP_WRITE_DATA_OFFSET, length, data, length);
    channel->vtable->execute(channel, DRIVER_COMMAND_DPP_WRITE, request.get(), request_bytes, 0, 0);
}

//
// Original 0x120d0: command 0x22 with a 300-byte stack path whose
// unconverted tail keeps the checked image's 0xCC stack fill.
//
void dpp_delete(Channel *channel, const char *path)
{
    wchar_t wide[176];
    memset(wide, 0xcc, sizeof(wide));

    dpp_path(path, wide, DPP_PATH_CHARS);
    channel->vtable->execute(channel, DRIVER_COMMAND_DPP_DELETE, wide, DPP_PATH_BYTES, 0, 0);
}

}

using namespace npetsec;

namespace {

struct DppItem {
    const char *path;
    uint32_t readable, writable;
};

const DppItem items[] = {
#include "dpp_items.inc"
};

struct Policy {
    int32_t identifier;
    uint32_t mask;                      // permitted CAM modes; 0 = any
};

const Policy policies[] = {
#include "dpp_policy.inc"
};

//
// Throws 20007 unless the current CAM mode is permitted for the item.
//
void authorize(int32_t identifier)
{
    for (const Policy &policy : policies) {
        if (policy.identifier != identifier)
            continue;

        if (!policy.mask || (static_cast<uint32_t>(g_config->mode) & policy.mask))
            return;

        const char *name = cam_mode_name(g_config->mode);
        char message[140];
        sprintf_s(message, "DPP item '%d' denied in CAM %s.", identifier, name);
        throw Error(20007, message);
    }

    char message[100];
    sprintf_s(message, "Unknown DPP item '%d' denied.", identifier);
    throw Error(20007, message);
}

const DppItem &item(int32_t identifier)
{
    if (identifier < 0 || identifier >= DPP_ITEM_COUNT) {
        char message[100];
        sprintf_s(message, "Unsupported DPP item specified (%d)", identifier);
        throw Error(30002, message);
    }

    return items[identifier];
}

void mutate(int32_t identifier, const void *input, uint32_t length, bool append)
{
    if (!input)
        throw Error(30002, "content is null.");

    LogContext context("Dpp");
    const DppItem &entry = item(identifier);

    if (!entry.writable) {
        char message[100];
        sprintf_s(message, "This item cannot be directly written (%d)", identifier);
        throw Error(20007, message);
    }

    authorize(identifier);

    Channel *channel = g_channel;
    dpp_write(channel, entry.path, input, length, append ? DppWriteAppend : DppWriteReplace);

    //
    // The DPP write is not rolled back if its subsequent provisioning-bit
    // update fails.
    //
    if (!append) {
        switch (identifier) {
        case DppItemCustomerNviLog:
            set_feature_bit(channel, FEATURE_BIT_DPP_CUSTOMER_NVI);
            break;

        case DppItemImageLabelDark:
        case DppItemImageLabelLight:
            set_feature_bit(channel, FEATURE_BIT_DPP_IMAGE_LABEL);
            break;

        case DppItemCoo:
            set_feature_bit(channel, FEATURE_BIT_DPP_COO);
            break;

        case DppItemImeiBarcode:
            set_feature_bit(channel, FEATURE_BIT_DPP_IMEI_BARCODE);
            break;
        }
    }
}

}

//
// Original 0x1bc2d.
//
extern "C" NPETSEC_STATUS NPETSEC_DppItemAppend(int32_t identifier, const void *input, uint32_t length)
{
    return boundary([&] {
        enter_export("NPETSEC_DppItemAppend");
        mutate(identifier, input, length, true);
    });
}

//
// Original 0x1bde5.
//
extern "C" NPETSEC_STATUS NPETSEC_DppItemWrite(int32_t identifier, const void *input, uint32_t length)
{
    return boundary([&] {
        enter_export("NPETSEC_DppItemWrite");
        mutate(identifier, input, length, false);
    });
}

//
// Original 0x1b775.  Deletion deliberately checks readability, not
// writability.
//
extern "C" NPETSEC_STATUS NPETSEC_DppItemDelete(int32_t identifier)
{
    return boundary([&] {
        enter_export("NPETSEC_DppItemDelete");

        LogContext context("Dpp");
        const DppItem &entry = item(identifier);

        if (!entry.readable) {
            char message[100];
            sprintf_s(message, "Attempting to read non-readable DPP item (%d)", identifier);
            throw Error(30002, message);
        }

        authorize(identifier);
        dpp_delete(g_channel, entry.path);
    });
}

//
// Original 0x1b8f9.  Reads are not CAM-gated.
//
extern "C" NPETSEC_STATUS NPETSEC_DppItemRead(int32_t identifier, uint32_t offset,
                                             void *output, uint32_t length)
{
    return boundary([&] {
        enter_export("NPETSEC_DppItemRead");

        if (!output)
            throw Error(30002, "content is null.");

        LogContext context("Dpp");
        const DppItem &entry = item(identifier);

        if (!entry.readable) {
            char message[100];
            sprintf_s(message, "Attempting to read non-readable DPP item (%d)", identifier);
            throw Error(30002, message);
        }

        dpp_read_file(g_channel, entry.path, offset, output, length);
    });
}

//
// Original 0x1bab9.
//
extern "C" NPETSEC_STATUS NPETSEC_DppItemSize(int32_t identifier, uint32_t *length)
{
    return boundary([&] {
        enter_export("NPETSEC_DppItemSize");

        if (!length)
            throw Error(30002, "size is null.");

        *length = 0;

        LogContext context("Dpp");
        *length = dpp_file_size(g_channel, item(identifier).path);
    });
}
