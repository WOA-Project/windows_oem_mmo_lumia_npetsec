//
// SSD partition hash: the SHA-1 of the whole SSD partition is stored in DPP
// item 18 ("\MMO\ssdhash.bin") and later compared against the partition.
//
// Original object 0x34e0/0x3818: {LogContext "Partition", LogContext
// "QcSsd", borrowed channel}.
//

#include "platform_api.h"
#include "dpp_internal.h"
#include "ssd.h"
#include <stdio.h>
#include <string.h>
#include <memory>
#include <vector>

namespace npetsec {

namespace {

static const GUID PARTITION_TYPE_SSD =
    {0x2c86e742, 0x745e, 0x4fdd, {0xbf, 0xd8, 0xb6, 0xa7, 0xac, 0x63, 0x87, 0x72}};

#define DRIVER_COMMAND_SSD_HEADER 0x41
#define DPP_ITEM_SSD_HASH 18
#define SSD_HEADER_SIZE 0x2000

}

//
// Original 0x3100c.
//
unsigned char *ssd_hash_partition(QcSsd *ssd, uint32_t *size)
{
    return hash_partition(&ssd->partition, PARTITION_TYPE_SSD, size);
}

//
// Original 0x30d84: compare a digest with DPP item 18 through the public
// DPP exports.  A missing item counts as valid (SSD not provisioned).
//
uint32_t ssd_compare_hash(QcSsd *, const unsigned char *digest, uint32_t size)
{
    uint32_t stored_size;

    if (NPETSEC_DppItemSize(DPP_ITEM_SSD_HASH, &stored_size) != 0) {

        //
        // "SSD appears to not be provisioned on this device: %d: %hs"
        //

        return 1;
    }

    unsigned char *stored = new unsigned char[stored_size];

    if (NPETSEC_DppItemRead(DPP_ITEM_SSD_HASH, 0, stored, stored_size) != 0) {
        char message[300];
        sprintf_s(message, "Unable to get ssd hash from dpp: %hs", NPETSEC_LastErrorStr());
        throw Error(NPETSEC_LastError(), message);
    }

    uint32_t valid = 0;

    if (stored_size == size && !memcmp(digest, stored, stored_size)) {
        valid = 1;
    }

    delete[] stored;
    return valid;
}

//
// Original 0x30f7c: replace DPP item 18 with the digest.
//
void ssd_store_hash(QcSsd *ssd, const unsigned char *digest, uint32_t size)
{
    LogContext dpp("Dpp");
    dpp_write(ssd->channel, "\\MMO\\ssdhash.bin", digest, size, DppWriteReplace);
}

//
// Original 0x30e88: hand the first 0x2000 bytes of the SSD partition to
// the driver (command 0x41, length-prefixed; the last three bytes of the
// heap request are transmitted as allocated).
//
void ssd_send_header(QcSsd *ssd)
{
    uint32_t size = SSD_HEADER_SIZE;
    std::unique_ptr<unsigned char[]> header(read_partition(&ssd->partition, PARTITION_TYPE_SSD, &size));
    const uint32_t request_size = size + 7;
    std::unique_ptr<unsigned char[]> request(new unsigned char[request_size]);
    const uint32_t length = SSD_HEADER_SIZE;
    memcpy(request.get(), &length, sizeof(length));
    memcpy_s(request.get() + 4, SSD_HEADER_SIZE, header.get(), SSD_HEADER_SIZE);
    ssd->channel->vtable->execute(ssd->channel, DRIVER_COMMAND_SSD_HEADER, request.get(), request_size, 0, 0);
}

}

using namespace npetsec;

//
// Original 0x17004.
//
extern "C" NPETSEC_STATUS NPETSEC_ValidateSsdHash(uint32_t *valid)
{
    return boundary([&]() {
        enter_export("NPETSEC_ValidateSsdHash");

        if (!valid) {
            throw Error(30002, "valid is null.");
        }

        *valid = 0;
        QcSsd ssd(g_channel);
        uint32_t size;
        unsigned char *digest = ssd_hash_partition(&ssd, &size);

        //
        // As in the original, the digest is only released when the
        // comparison returns.
        //

        *valid = ssd_compare_hash(&ssd, digest, size);
        delete[] digest;
    });
}

//
// Original 0x1fb7c.
//
extern "C" NPETSEC_STATUS NPETSEC_ProvisionSsdHash()
{
    return boundary([&]() {
        enter_export("NPETSEC_ProvisionSsdHash");

        QcSsd ssd(g_channel);
        std::vector<std::unique_ptr<unsigned char[]>> digests;
        uint32_t size;
        digests.emplace_back(ssd_hash_partition(&ssd, &size));
        ssd_store_hash(&ssd, digests.back().get(), size);
    });
}
