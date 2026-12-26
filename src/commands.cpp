//
// commands.cpp
//
// Secure RPMB ("SecRpmb") and hardware random number ("Random") services.
//
// Every request is a little-endian packet sent through the borrowed secure
// driver channel (g_channel). Responses that carry data start with a
// 32-bit byte count followed by the payload, which is why each response
// buffer is allocated a few bytes larger than the caller's capacity.
//

#include "recovery_internal.h"
#include "sec_constants.h"

#include <memory>
#include <string.h>

namespace npetsec {

//
// RPMB identifiers accepted by the secure service. Reads accept 1, 2 and 4;
// writes only accept 4.
//

enum RpmbId : int32_t {
    RpmbIdRead1 = 1,
    RpmbIdRead2 = 2,
    RpmbIdShared = 4,
};

//
// Wire layout helpers: packets are byte arrays, so 32-bit fields are copied
// rather than dereferenced to avoid unaligned accesses.
//

static void StoreUInt32(void *buffer, uint32_t value)
{
    memcpy(buffer, &value, 4);
}

static uint32_t LoadUInt32(const void *buffer)
{
    uint32_t value;

    memcpy(&value, buffer, 4);
    return value;
}

//
// rpmb_read - SecRpmb::Read (original 0x1002afd8).
//
// Request:  { uint32 id, uint32 capacity } (padded to capacity + 7 bytes).
// Response: { uint32 returned, uint8 data[returned] }.
//
// Copies the returned bytes into buffer (bounded by *length through
// memcpy_s) and then publishes the returned byte count in *length.
// Throws Error(30002) for an unsupported RPMB identifier. Note that, as in
// the original, both packet buffers are allocated before the identifier is
// validated.
//

void rpmb_read(Channel *channel, int32_t id, void *buffer, uint32_t *length)
{
    uint32_t packetBytes = *length + 7;
    std::unique_ptr<unsigned char[]> request(new unsigned char[packetBytes]());
    std::unique_ptr<unsigned char[]> response(new unsigned char[packetBytes]());

    if (id != RpmbIdRead1 && id != RpmbIdRead2 && id != RpmbIdShared) {
        throw Error(30002, "Unsupported sec RPMB read id specified.");
    }

    StoreUInt32(request.get(), static_cast<uint32_t>(id));
    StoreUInt32(request.get() + 4, *length);

    channel->vtable->execute(channel,
                             SecCmdRpmbSecRead,
                             request.get(),
                             packetBytes,
                             response.get(),
                             packetBytes);

    memcpy_s(buffer, *length, response.get() + 4, LoadUInt32(response.get()));
    *length = LoadUInt32(response.get());
}

//
// rpmb_write - SecRpmb::Write (original 0x1002b138).
//
// Request: { uint32 id (always 4), uint32 length, uint8 data[length] },
// padded to length + 11 bytes. No response payload.
//

void rpmb_write(Channel *channel, int32_t id, const void *buffer, uint32_t length)
{
    uint32_t packetBytes = length + 11;
    std::unique_ptr<unsigned char[]> request(new unsigned char[packetBytes]());

    if (id != RpmbIdShared) {
        throw Error(30002, "Unsupported sec RPMB write id specified.");
    }

    StoreUInt32(request.get(), RpmbIdShared);
    StoreUInt32(request.get() + 4, length);
    memcpy_s(request.get() + 8, length, buffer, length);

    channel->vtable->execute(channel, SecCmdRpmbSecWrite, request.get(), packetBytes, 0, 0);
}

//
// rpmb_create_partition - SecRpmb::CreatePartition (original 0x1002b230).
//
// Partition creation is a write command with an all-zero 12-byte packet
// (id 0, length 0).
//

void rpmb_create_partition(Channel *channel)
{
    unsigned char request[12] = {};

    channel->vtable->execute(channel, SecCmdRpmbSecWrite, request, 12, 0, 0);
}

//
// get_random - Random::GetRandom (original 0x10029b3c).
//
// Request:  uint32 length.
// Response: { uint32 returned, uint8 data[returned] }.
//
// Only copies data when the service returned between 1 and length bytes;
// any other count leaves the caller's buffer untouched without an error.
//

void get_random(Channel *channel, void *buffer, uint32_t length)
{
    if (!buffer) {
        throw Error(10001, "Null pointer npetsec::Random::GetRandom");
    }

    if (!length) {
        throw Error(10001, "Length zero npetsec::Random::GetRandom");
    }

    uint32_t responseBytes = length + 7;
    std::unique_ptr<unsigned char[]> response(new unsigned char[responseBytes]());

    channel->vtable->execute(channel, SecCmdGetRandom, &length, 4, response.get(), responseBytes);

    uint32_t returned = LoadUInt32(response.get());

    if (returned > 0 && returned <= length) {
        memcpy_s(buffer, length, response.get() + 4, returned);
    }
}

} // namespace npetsec

using namespace npetsec;

//
// Exports. boundary() resets the last error and converts exceptions into an
// NPETSEC_STATUS; enter_export requires a prior Init() and checks the export
// name against the configuration access mode (CAM) authorization policy.
//

extern "C" NPETSEC_STATUS NPETSEC_RpmbSecRead(int32_t id, void *buffer, uint32_t *length)
{
    return boundary([&]() {
        enter_export("NPETSEC_RpmbSecRead");
        LogContext context("SecRpmb");

        rpmb_read(g_channel, id, buffer, length);
    });
}

extern "C" NPETSEC_STATUS NPETSEC_RpmbSecWrite(int32_t id, const void *buffer, uint32_t length)
{
    return boundary([&]() {
        enter_export("NPETSEC_RpmbSecWrite");
        LogContext context("SecRpmb");

        rpmb_write(g_channel, id, buffer, length);
    });
}

extern "C" NPETSEC_STATUS NPETSEC_RpmbSecPartitionCreate(void)
{
    return boundary([&]() {
        enter_export("NPETSEC_RpmbSecPartitionCreate");
        LogContext context("SecRpmb");

        rpmb_create_partition(g_channel);
    });
}

//
// Note the original ordering: the outer "GetRandomData" log context is
// created before the authorization check, the "Random" one after it.
//

extern "C" NPETSEC_STATUS NPETSEC_GetRandomData(void *buffer, uint32_t length)
{
    return boundary([&]() {
        LogContext outer("GetRandomData");
        enter_export("NPETSEC_GetRandomData");
        LogContext context("Random");

        get_random(g_channel, buffer, length);
    });
}
