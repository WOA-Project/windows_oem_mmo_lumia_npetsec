//
// UEFI-backed permanent storage items and the persistent feature bits.
//
// The "PermanentStorage" UEFI variable holds a fixed 1024-byte image split
// into nine items; item 8 holds the eight feature-flag bytes.
//

#include "production_flags.h"
#include <memory>
#include <stdio.h>
#include <string.h>

#define DRIVER_COMMAND_UEFI_READ            0x28
#define DRIVER_COMMAND_UEFI_WRITE           0x29

#define UEFI_REQUEST_GUID_OFFSET            80
#define UEFI_REQUEST_SIZE_OFFSET            96
#define UEFI_REQUEST_ATTRIBUTES_OFFSET      100
#define UEFI_REQUEST_DATA_OFFSET            104
#define UEFI_READ_REQUEST_BYTES             100
#define UEFI_READ_REPLY_DATA_OFFSET         8

#define PERMANENT_STORAGE_BYTES             1024
#define PERMANENT_READ_REPLY_BYTES          1035
#define PERMANENT_WRITE_REQUEST_BYTES       1131
#define PERMANENT_STORAGE_ATTRIBUTES        7       // NV | BS | RT

#define PERMANENT_ITEM_MAX                  8
#define PERMANENT_ITEM_FEATURE_FLAGS        8
#define FEATURE_BIT_PUBLIC_MAX              1

namespace npetsec {
namespace {

#include "production_flags.inc"

struct PermanentItem {
    uint32_t offset;
    uint32_t bytes;
};

const PermanentItem permanent_items[] = {
    {0, 20},
    {20, 1},
    {21, 2},
    {23, 33},
    {56, 49},
    {105, 33},
    {138, 49},
    {187, 100},
    {287, 8}
};

void read_storage(Channel *channel, unsigned char (&storage)[PERMANENT_STORAGE_BYTES])
{
    unsigned char request[UEFI_READ_REQUEST_BYTES];

    memset(request, 0xcc, sizeof(request));
    memcpy(request, variable_name, sizeof(variable_name));
    memcpy(request + UEFI_REQUEST_GUID_OFFSET, variable_guid, 16);

    uint32_t capacity = sizeof(storage);
    memcpy(request + UEFI_REQUEST_SIZE_OFFSET, &capacity, 4);

    std::unique_ptr<unsigned char[]> reply(new unsigned char[PERMANENT_READ_REPLY_BYTES]);
    channel->vtable->execute(channel,
                             DRIVER_COMMAND_UEFI_READ,
                             request,
                             sizeof(request),
                             reply.get(),
                             PERMANENT_READ_REPLY_BYTES);

    uint32_t count;
    memcpy(&count, reply.get(), 4);

    if (count != capacity)
        throw Error(20002, "Permanent storage size in uefi is not correct.");

    memcpy(storage, reply.get() + UEFI_READ_REPLY_DATA_OFFSET, sizeof(storage));
}

}

//
// Original 0x23d9c.
//
uint32_t permanent_item_size(int32_t item)
{
    if (item < 0 || item > PERMANENT_ITEM_MAX)
        throw Error(30002, "Invalid permanent data item identifier specified.");

    return permanent_items[item].bytes;
}

//
// Original 0x23fe8.
//
void read_permanent_item(Channel *channel, int32_t item, void *data, uint32_t *bytes)
{
    //
    // Read/write have only the original signed upper-bound check; negative
    // IDs are outside their inherited table-index precondition, unlike the
    // size API.
    //
    if (item > PERMANENT_ITEM_MAX)
        throw Error(30002, "Invalid permanent data item identifier specified.");

    const PermanentItem &entry = permanent_items[item];

    if (*bytes < entry.bytes)
        throw Error(20010, "Insufficient buffer provided for specified data item.");

    unsigned char storage[PERMANENT_STORAGE_BYTES];
    read_storage(channel, storage);

    memcpy_s(data, *bytes, storage + entry.offset, entry.bytes);
    *bytes = entry.bytes;
}

//
// Original 0x23e00: read-modify-write of the whole storage image.
//
void write_permanent_item(Channel *channel, int32_t item, const void *data, uint32_t bytes)
{
    if (item > PERMANENT_ITEM_MAX)
        throw Error(30002, "Invalid permanent data item identifier specified.");

    const PermanentItem &entry = permanent_items[item];

    if (bytes > entry.bytes)
        throw Error(20010, "Too large a buffer provided for specified data item.");

    unsigned char storage[PERMANENT_STORAGE_BYTES];
    read_storage(channel, storage);
    memcpy_s(storage + entry.offset, entry.bytes, data, bytes);

    std::unique_ptr<unsigned char[]> request(new unsigned char[PERMANENT_WRITE_REQUEST_BYTES]);
    memcpy(request.get(), variable_name, sizeof(variable_name));
    memcpy(request.get() + UEFI_REQUEST_GUID_OFFSET, variable_guid, 16);

    uint32_t capacity = sizeof(storage), attributes = PERMANENT_STORAGE_ATTRIBUTES;
    memcpy(request.get() + UEFI_REQUEST_SIZE_OFFSET, &capacity, 4);
    memcpy(request.get() + UEFI_REQUEST_ATTRIBUTES_OFFSET, &attributes, 4);
    memcpy(request.get() + UEFI_REQUEST_DATA_OFFSET, storage, sizeof(storage));

    //
    // The original heap name slack and the final three bytes are not
    // zero-initialized.
    //
    channel->vtable->execute(channel, DRIVER_COMMAND_UEFI_WRITE, request.get(), PERMANENT_WRITE_REQUEST_BYTES, 0, 0);
}

void read_feature_mask(Channel *channel, void *mask)
{
    PermanentContext permanent(channel);
    uint32_t bytes = flags_size;

    read_permanent_item(permanent.channel, PERMANENT_ITEM_FEATURE_FLAGS, mask, &bytes);
}

void set_feature_bit(Channel *channel, uint32_t bit)
{
    PermanentContext permanent(channel);
    unsigned char mask[8];
    uint32_t bytes = sizeof(mask);

    read_permanent_item(permanent.channel, PERMANENT_ITEM_FEATURE_FLAGS, mask, &bytes);

    if (bit >= sizeof(mask) * 8) {
        char message[100];
        sprintf_s(message, "Feature bit is out of range: %d", static_cast<int32_t>(bit));
        throw Error(30002, message);
    }

    mask[bit >> 3] |= static_cast<unsigned char>(1u << (bit & 7));

    //
    // The write re-reads storage: only the eight flag bytes come from the
    // first read.
    //
    write_permanent_item(permanent.channel, PERMANENT_ITEM_FEATURE_FLAGS, mask, sizeof(mask));
}

}

using namespace npetsec;

//
// Original 0x16efd.
//
extern "C" NPETSEC_STATUS NPETSEC_PermanentDataItemSize(int32_t item, uint32_t *bytes)
{
    return boundary([&] {
        enter_export("NPETSEC_PermanentDataItemSize");

        if (!bytes)
            throw Error(30002, "size is null.");

        PermanentContext permanent(g_channel);
        *bytes = permanent_item_size(item);
    });
}

//
// Original 0x16dd1.
//
extern "C" NPETSEC_STATUS NPETSEC_PermanentDataItemRead(int32_t item, void *data, uint32_t *bytes)
{
    return boundary([&] {
        enter_export("NPETSEC_PermanentDataItemRead");

        if (!bytes)
            throw Error(30002, "size is null.");

        if (!data)
            throw Error(30002, "data is null.");

        PermanentContext permanent(g_channel);
        read_permanent_item(permanent.channel, item, data, bytes);
    });
}

//
// Original 0x16ccd.
//
extern "C" NPETSEC_STATUS NPETSEC_PermanentDataItemWrite(
    int32_t item, const void *data, uint32_t bytes)
{
    return boundary([&] {
        enter_export("NPETSEC_PermanentDataItemWrite");

        if (!data)
            throw Error(30002, "data is null.");

        PermanentContext permanent(g_channel);
        write_permanent_item(permanent.channel, item, data, bytes);
    });
}

//
// Original 0x1d741.
//
extern "C" NPETSEC_STATUS NPETSEC_GetFeatureBitMask(uint8_t mask[8])
{
    return boundary([&] {
        enter_export("NPETSEC_GetFeatureBitMask");
        read_feature_mask(g_channel, mask);
    });
}

//
// Original 0x1d81d.  Only bits 0 and 1 may be set through the public API.
//
extern "C" NPETSEC_STATUS NPETSEC_FeatureBitSet(int32_t bit)
{
    return boundary([&] {
        enter_export("NPETSEC_FeatureBitSet");

        if (bit < 0 || bit > FEATURE_BIT_PUBLIC_MAX) {
            char message[100];
            sprintf_s(message, "Setting of specified feature bit is denied (%d)", bit);
            throw Error(30002, message);
        }

        set_feature_bit(g_channel, static_cast<uint32_t>(bit));
    });
}
