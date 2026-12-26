//
// Raw GPT partition location and zeroing (modem FSG / modemst1 / modemst2).
//
// Original object 0x892c/0x8ac0: {LogContext "Partition", borrowed channel}.
//

#include "platform_api.h"
#include "crypto_hash.h"
#include "dpp_internal.h"
#include "qc_diag.h"
#include <winioctl.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <memory>
#include <vector>

namespace npetsec {

//
// Qualcomm partition type GUIDs (original data 0x10072500/0x725a0/0x725b0).
//

extern const GUID PARTITION_TYPE_FSG =
    {0x638ff8e2, 0x22c9, 0xe33b, {0x8f, 0x5d, 0x0e, 0x81, 0x68, 0x6a, 0x68, 0xcb}};
static const GUID PARTITION_TYPE_MODEMST1 =
    {0xebbeadaf, 0x22c9, 0xe33b, {0x8f, 0x5d, 0x0e, 0x81, 0x68, 0x6a, 0x68, 0xcb}};
static const GUID PARTITION_TYPE_MODEMST2 =
    {0x0a288b1f, 0x22c9, 0xe33b, {0x8f, 0x5d, 0x0e, 0x81, 0x68, 0x6a, 0x68, 0xcb}};

#define PHYSICAL_DRIVE_LAST 5
#define LAYOUT_INITIAL_ENTRIES 0xf
#define LAYOUT_ENTRY_SIZE 0x90
#define LAYOUT_HEADER_SLACK 0xc0
#define ZERO_CHUNK 0x400
#define HASH_CHUNK 0x400
#define SHA1_DIGEST_SIZE 0x14
#define PARTITION_READ_LIMIT 0x19000

struct Partition {
    LogContext log;
    Channel *channel;
    explicit Partition(Channel *transport) : log("Partition"), channel(transport) {}
};

static Error disk_error(int32_t code, const char *message)
{
    return Error(code, message);
}

//
// Original 0x22bc0: find the partition with the given GPT type on
// \\.\PhysicalDrive0..5.  Any drive that cannot be opened or queried ends
// the search with an error; only GPT disks are accepted.
//
void find_partition(const GUID &type, LARGE_INTEGER *offset, LARGE_INTEGER *length,
                    wchar_t (&volume)[MAX_PATH + 4])
{
    char message[200];
    uint32_t drive = 0;
    bool found = false;

    for (;;) {
        wchar_t path[MAX_PATH + 4];
        swprintf_s(path, MAX_PATH + 4, L"\\\\.\\%s%u", L"PhysicalDrive", drive);
        HANDLE disk = platform_api.create_file(path, GENERIC_READ | GENERIC_WRITE,
                                               FILE_SHARE_READ | FILE_SHARE_WRITE, 0,
                                               OPEN_EXISTING, 0, 0);

        if (disk == INVALID_HANDLE_VALUE) {
            sprintf_s(message, "Unable to open disk device %ls: %d", path,
                      platform_api.last_error());
            throw disk_error(20002, message);
        }

        uint32_t entries = LAYOUT_INITIAL_ENTRIES;
        unsigned char *layout = 0;

        while (!layout) {
            const uint32_t size = entries * LAYOUT_ENTRY_SIZE + LAYOUT_HEADER_SLACK;
            layout = new unsigned char[size];
            DWORD returned = 0;

            if (!platform_api.ioctl(disk, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, 0, 0, layout, size,
                                    &returned, 0)) {
                const DWORD error = platform_api.last_error();

                if (error != ERROR_INSUFFICIENT_BUFFER) {
                    sprintf_s(message, "Unable to get drive layout: %d", error);
                    throw disk_error(20002, message);
                }

                entries *= 2;
                delete[] layout;
                layout = 0;
            }
        }

        const DRIVE_LAYOUT_INFORMATION_EX *information =
            reinterpret_cast<const DRIVE_LAYOUT_INFORMATION_EX *>(layout);

        if (information->PartitionStyle != PARTITION_STYLE_GPT) {
            sprintf_s(message, "Unknown partition style on disk: %d", information->PartitionStyle);
            throw disk_error(20002, message);
        }

        for (DWORD index = 0; index < information->PartitionCount; ++index) {
            const PARTITION_INFORMATION_EX &entry = information->PartitionEntry[index];

            if (!memcmp(&entry.Gpt.PartitionType, &type, sizeof(GUID))) {
                memcpy(offset, &entry.StartingOffset, sizeof(*offset));
                memcpy(length, &entry.PartitionLength, sizeof(*length));
                found = true;
                break;
            }
        }

        delete[] layout;
        platform_api.close(disk);

        if (found) {
            break;
        }

        const bool more = drive < PHYSICAL_DRIVE_LAST;
        ++drive;

        if (!more) {
            break;
        }
    }

    if (!found) {
        throw Error(20002, "Unable to locate SSD partition.");
    }

    swprintf_s(volume, MAX_PATH + 4, L"\\\\.\\PhysicalDrive%u", drive);
}

//
// Original 0x27158: zero a whole partition with unbuffered write-through
// 0x400-byte writes.  As in the original, the SetFilePointerEx BOOL is
// compared against -1, so a failed seek is not detected.
//
static void zero_partition(Partition *, const GUID &type)
{
    char message[200];
    LARGE_INTEGER offset;
    LARGE_INTEGER remaining;
    wchar_t volume[MAX_PATH + 4];
    find_partition(type, &offset, &remaining, volume);

    //
    // "Partition found on '%ls' at %lld bytes."
    //

    HANDLE disk = platform_api.create_file(volume, GENERIC_READ | GENERIC_WRITE,
                                           FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OPEN_EXISTING,
                                           FILE_FLAG_WRITE_THROUGH | FILE_FLAG_NO_BUFFERING, 0);

    if (disk == INVALID_HANDLE_VALUE) {
        sprintf_s(message, "Unable to open volume '%ls': %d.", volume, platform_api.last_error());
        throw disk_error(20002, message);
    }

    if (platform_api.set_file_pointer(disk, offset, 0, FILE_BEGIN) == -1) {
        platform_api.close(disk);
        sprintf_s(message, "Unable to seek volume '%ls' to offset %lld: %d.", volume,
                  offset.QuadPart, platform_api.last_error());
        throw disk_error(20002, message);
    }

    //
    // "Zeroing %lld bytes of the partition."
    //

    unsigned char zeros[ZERO_CHUNK];
    memset(zeros, 0, sizeof(zeros));

    while (remaining.QuadPart != 0) {
        const DWORD chunk = remaining.QuadPart < ZERO_CHUNK
                                ? static_cast<DWORD>(remaining.QuadPart) : ZERO_CHUNK;

        if (!platform_api.write_file(disk, zeros, chunk, 0, 0)) {
            platform_api.close(disk);

            //
            // The original formats the volume name pointer with %ld.
            //

            sprintf_s(message, "Unable to write to volume '%ld': %d",
                      static_cast<long>(reinterpret_cast<uintptr_t>(volume)),
                      platform_api.last_error());
            throw disk_error(20001, message);
        }

        remaining.QuadPart -= chunk;
    }

    platform_api.flush_file(disk);
    platform_api.close(disk);
}

//
// Original 0x233e0: read the first *size bytes of the partition of the
// given type (the whole partition when *size is 0) into a new[] buffer.
// The partition must be larger than the request and at most 0x19000 bytes.
// As elsewhere the SetFilePointerEx BOOL is compared against -1, and the
// number of bytes actually read is not checked (original).
//
unsigned char *read_partition(LogContext *, const GUID &type, uint32_t *size)
{
    char message[200];
    LARGE_INTEGER offset;
    LARGE_INTEGER length;
    wchar_t volume[MAX_PATH + 4];
    find_partition(type, &offset, &length, volume);

    HANDLE disk = platform_api.create_file(volume, GENERIC_READ | GENERIC_WRITE,
                                           FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OPEN_EXISTING,
                                           FILE_FLAG_WRITE_THROUGH | FILE_FLAG_NO_BUFFERING, 0);

    if (disk == INVALID_HANDLE_VALUE) {
        sprintf_s(message, "Unable to open volume: %d.", platform_api.last_error());
        throw Error(20002, message);
    }

    //
    // "Partition offset: %lld, size %lld."
    //
    // The two size checks run before the cleanup scope: the original leaves
    // the volume handle open when they fail.
    //

    if (length.QuadPart > PARTITION_READ_LIMIT) {
        sprintf_s(message, "Partition too large to read (%lld bytes.)", length.QuadPart);
        throw Error(20002, message);
    }

    if (length.QuadPart <= static_cast<LONGLONG>(*size)) {
        sprintf_s(message, "Partition smaller than requested read size (%lld bytes.)",
                  length.QuadPart);
        throw Error(30002, message);
    }

    if (*size == 0) {
        *size = length.LowPart;
    }

    unsigned char *data = 0;

    try {
        data = new unsigned char[*size];

        if (platform_api.set_file_pointer(disk, offset, 0, FILE_BEGIN) == -1) {
            sprintf_s(message, "Unable to seek volume to partition start: %d.",
                      platform_api.last_error());
            throw Error(20002, message);
        }

        DWORD read;

        if (!platform_api.read_file(disk, data, *size, &read, 0)) {
            sprintf_s(message, "Unable to read partition data: %d", platform_api.last_error());
            throw Error(20002, message);
        }
    } catch (...) {
        delete[] data;
        platform_api.close(disk);
        throw;
    }

    platform_api.close(disk);
    return data;
}

//
// Original 0x237cc: SHA-1 of a whole partition, read with unbuffered
// write-through 0x400-byte reads.  Returns a new[] digest and its size.
//
// The volume handle is closed (and the error rethrown) only for failures
// after it was opened; a zero-byte read leaves the remaining count
// unchanged, exactly as in the original loop.
//
unsigned char *hash_partition(LogContext *, const GUID &type, uint32_t *size)
{
    char message[200];
    LARGE_INTEGER offset;
    LARGE_INTEGER remaining;
    wchar_t volume[MAX_PATH + 4];
    find_partition(type, &offset, &remaining, volume);

    uint32_t context_size;
    uint32_t status = hash_context_size(&context_size, HashSha1);

    if (status != HASH_STATUS_SUCCESS) {
        sprintf_s(message, "Unable to get crypto context size (%x).", status);
        throw Error(10001, message);
    }

    std::unique_ptr<unsigned char[]> context(new unsigned char[context_size]);
    status = hash_init(context.get(), HashSha1);

    if (status != HASH_STATUS_SUCCESS) {
        sprintf_s(message, "Unable to initialize crypto hash (%x).", status);
        throw Error(10001, message);
    }

    HANDLE disk = platform_api.create_file(volume, GENERIC_READ | GENERIC_WRITE,
                                           FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OPEN_EXISTING,
                                           FILE_FLAG_WRITE_THROUGH | FILE_FLAG_NO_BUFFERING, 0);

    if (disk == INVALID_HANDLE_VALUE) {
        sprintf_s(message, "Unable to open volume: %d.", platform_api.last_error());
        throw Error(20002, message);
    }

    //
    // "Partition offset: %lld, size %lld."
    //

    try {
        if (platform_api.set_file_pointer(disk, offset, 0, FILE_BEGIN) == -1) {
            sprintf_s(message, "Unable to seek volume to partition start: %d.",
                      platform_api.last_error());
            throw Error(20002, message);
        }

        unsigned char chunk[HASH_CHUNK];

        while (remaining.QuadPart != 0) {
            const DWORD request = remaining.QuadPart < HASH_CHUNK
                                      ? static_cast<DWORD>(remaining.QuadPart) : HASH_CHUNK;
            DWORD read;

            if (!platform_api.read_file(disk, chunk, request, &read, 0)) {
                sprintf_s(message, "Unable to read partition data: %d",
                          platform_api.last_error());
                throw Error(20002, message);
            }

            status = hash_update(context.get(), chunk, read);

            if (status != HASH_STATUS_SUCCESS) {
                sprintf_s(message, "Hash calculation failure (%x).", status);
                throw Error(10001, message);
            }

            remaining.QuadPart -= read;
        }
    } catch (...) {
        platform_api.close(disk);
        throw;
    }

    platform_api.close(disk);
    *size = SHA1_DIGEST_SIZE;
    unsigned char *digest = new unsigned char[*size];
    status = hash_final(context.get(), digest, SHA1_DIGEST_SIZE, HASH_OUTPUT_LEADING);

    if (status != HASH_STATUS_SUCCESS) {
        delete[] digest;
        sprintf_s(message, "Unable to retrieve hash value (%x)", status);
        throw Error(10001, message);
    }

    return digest;
}

}

using namespace npetsec;

//
// Original 0x1e7d8.
//
extern "C" NPETSEC_STATUS NPETSEC_QcEraseModemPartition(int32_t erase_fsg, int32_t erase_modemst1,
                                                        int32_t erase_modemst2, int32_t confirm)
{
    return boundary([&]() {
        enter_export("NPETSEC_QcEraseModemPartition");

        if (confirm == 0) {
            throw Error(20007, "You do not seem to know what you are doing.");
        }

        Partition partition(g_channel);

        if (erase_fsg) {
            zero_partition(&partition, PARTITION_TYPE_FSG);
        }

        if (erase_modemst1) {
            zero_partition(&partition, PARTITION_TYPE_MODEMST1);
        }

        if (erase_modemst2) {
            zero_partition(&partition, PARTITION_TYPE_MODEMST2);
        }
    });
}

//
// InitializeQcGoldenCopy: hash the FSG partition, ask the modem to make its
// EFS golden copy, hash FSG again and require it to have changed, then
// store the new hash in DPP item 22 ("\MMO\fsghash.bin", replaced).
// Digests are owned by the export until it returns.
// Original 0x1fe04.
//
//
extern "C" NPETSEC_STATUS NPETSEC_InitializeQcGoldenCopy()
{
    return boundary([&]() {
        enter_export("NPETSEC_InitializeQcGoldenCopy");

        std::vector<std::unique_ptr<unsigned char[]>> digests;
        LogContext partition("Partition");

        uint32_t before_size = 0;
        digests.emplace_back(hash_partition(&partition, PARTITION_TYPE_FSG, &before_size));
        unsigned char *before = digests.back().get();

        QcDiagFs fs;
        efs_hello(&fs);
        efs_make_golden_copy(&fs);

        ConfigContext config(g_channel);
        uint32_t after_size = 0;
        digests.emplace_back(hash_partition(&partition, PARTITION_TYPE_FSG, &after_size));
        unsigned char *after = digests.back().get();

        if (before_size != after_size) {
            throw Error(10001, "Hash length varies between hash calculations.");
        }

        if (!memcmp(before, after, before_size)) {
            throw Error(20001, "The golden copy appears to not have been made.");
        }

        LogContext dpp("Dpp");
        dpp_write(g_channel, "\\MMO\\fsghash.bin", after, before_size, DppWriteReplace);
    });
}
