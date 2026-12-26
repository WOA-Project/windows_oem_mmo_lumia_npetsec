//
// Service tag exports.
//
// The legacy service tag is produced by the driver from caller-supplied
// backend data (commands 0x1b size / 0x1c read).  Service tag 3 (command
// 0x37) is additionally followed by the device-certificate signature, the
// device certificate and the labeling CA certificate.
//
// Original object: {LogContext "ServiceTag", borrowed channel}.
//

#include "devcert.h"
#include <stdio.h>
#include <memory>
#include <string.h>

namespace npetsec {

#define DRIVER_COMMAND_SERVICE_TAG_SIZE     0x1b
#define DRIVER_COMMAND_SERVICE_TAG          0x1c
#define DRIVER_COMMAND_SERVICE_TAG3         0x37

#define SERVICE_TAG_REQUEST_EXTRA           11      // {DWORD length, DWORD capacity} + 3
#define SERVICE_TAG3_REQUEST_EXTRA          0x17    // five DWORDs + 3
#define SERVICE_TAG_REPLY_EXTRA             7       // DWORD length + 3
#define SERVICE_TAG3_BLOCK_HEADERS          0x18    // three {tag, length} headers
#define SERVICE_TAG3_LENGTH_FIELD           8

struct ServiceTag {
    LogContext log;
    Channel *channel;

    explicit ServiceTag(Channel *transport) : log("ServiceTag"), channel(transport) {}
    ~ServiceTag() {}
};

//
// Original 0x2d0b8.
//
static void service_tag_read(
    ServiceTag *self, const void *backend, uint32_t backend_length,
    void *output, uint32_t *length)
{
    //
    // Both serialized counts remain DWORDs; native size_t is only a CRT
    // parameter.
    //
    const uint32_t request_bytes = backend_length + SERVICE_TAG_REQUEST_EXTRA;
    const uint32_t response_bytes = *length + SERVICE_TAG_REPLY_EXTRA;
    std::unique_ptr<unsigned char[]> request(new unsigned char[request_bytes]);
    std::unique_ptr<unsigned char[]> response(new unsigned char[response_bytes]);

    memcpy(request.get(), &backend_length, 4);
    memcpy(request.get() + 4, length, 4);
    memcpy_s(request.get() + 8, backend_length, backend, backend_length);

    //
    // The original transmits three unwritten heap tail bytes, not native
    // padding.
    //
    self->channel->vtable->execute(self->channel,
                                   DRIVER_COMMAND_SERVICE_TAG,
                                   request.get(),
                                   request_bytes,
                                   response.get(),
                                   response_bytes);

    uint32_t returned;

    memcpy(&returned, response.get(), 4);
    memcpy_s(output, *length, response.get() + 4, returned);
    *length = returned;
}

//
// Original 0x2d230.
//
static uint32_t service_tag_size(ServiceTag *self, uint32_t selector)
{
    uint32_t size = 0xccccccccu;

    self->channel->vtable->execute(self->channel, DRIVER_COMMAND_SERVICE_TAG_SIZE, &selector, 4, &size, 4);
    return size;
}

//
// Parameters of the service tag 3 request and of the device-certificate
// signature that accompanies it (the tag reads "3TVS" in memory).
//

#define SERVICE_TAG3_SIGN_CONTEXT 0xdead3100u
#define SERVICE_TAG3_SIGN_FLAGS   0x80u
#define SERVICE_TAG3_SIGN_TAG     0x53565433u

//
// Original 0x2c960: service tag 3, command 0x37 with {DWORD backend
// length, DWORD response capacity, three signature parameters, backend}
// in backend + 0x17 bytes (three unwritten heap tail bytes), reply
// {DWORD length, data} in capacity + 7 bytes.  The reply is followed by
// {0x90, length} and the device-certificate signature, {0xa0, length} and
// the device certificate payload, {0xb0, length} and the labeling CA
// certificate, every block padded to a DWORD multiple.  The DWORD at
// offset 8 of the tag (its own length field) is grown by the appended
// blocks.  The caller's buffer is zeroed over its whole capacity first.
//
static void service_tag3_read(ServiceTag *self, const void *backend, uint32_t backend_length,
                              uint32_t sign_context, uint32_t sign_flags, uint32_t sign_tag,
                              uint32_t sign_reserved, void *tag, uint32_t *length)
{
    const uint32_t request_bytes = backend_length + SERVICE_TAG3_REQUEST_EXTRA;
    const uint32_t response_bytes = *length + SERVICE_TAG_REPLY_EXTRA;
    std::unique_ptr<unsigned char[]> request(new unsigned char[request_bytes]);
    std::unique_ptr<unsigned char[]> response(new unsigned char[response_bytes]);
    const uint32_t header[5] = {backend_length, *length, sign_flags, sign_tag, sign_reserved};

    memcpy(request.get(), header, sizeof(header));
    memcpy_s(request.get() + sizeof(header), backend_length, backend, backend_length);
    self->channel->vtable->execute(self->channel, DRIVER_COMMAND_SERVICE_TAG3, request.get(),
                                   request_bytes, response.get(), response_bytes);

    uint32_t returned;

    memcpy(&returned, response.get(), sizeof(returned));

    DevCert cert(self->channel);
    uint32_t signature_length = devcert_signature_size(&cert);
    std::unique_ptr<unsigned char[]> signature(new unsigned char[signature_length]);

    devcert_sign(&cert, sign_context, sign_flags, sign_tag, sign_reserved, signature.get(),
                 &signature_length);

    uint32_t labeling_length = 0;
    std::unique_ptr<unsigned char[]> labeling(devcert_read_labeling_ca(&cert, &labeling_length));
    uint32_t device_length = 0;
    std::unique_ptr<unsigned char[]> device(devcert_read_payload(&cert, &device_length));
    const uint32_t appended = align_dword(signature_length) + align_dword(labeling_length) +
                              align_dword(device_length) + SERVICE_TAG3_BLOCK_HEADERS;
    uint32_t remaining = align_dword(returned) + appended;

    if (*length < remaining) {
        char message[120];
        sprintf_s(message,
                  "Too small buffer for the service tag 3 response (%d bytes required).",
                  remaining);
        throw Error(20010, message);
    }

    memset(tag, 0, *length);
    *length = remaining;

    unsigned char *cursor = static_cast<unsigned char *>(tag);

    memcpy_s(cursor, remaining, response.get() + 4, returned);
    remaining -= align_dword(returned);
    cursor += align_dword(returned);

    uint32_t tag_length;

    memcpy(&tag_length, static_cast<unsigned char *>(tag) + SERVICE_TAG3_LENGTH_FIELD, sizeof(tag_length));
    tag_length += appended;
    memcpy(static_cast<unsigned char *>(tag) + SERVICE_TAG3_LENGTH_FIELD, &tag_length, sizeof(tag_length));

    const struct {
        uint32_t tag;
        const unsigned char *data;
        uint32_t length;
    } blocks[] = {
        {DevCertBlockSignature, signature.get(), signature_length},
        {DevCertBlockDeviceCert, device.get(), device_length},
        {DevCertBlockLabelingCa, labeling.get(), labeling_length},
    };

    for (const auto &block : blocks) {
        const uint32_t block_header[2] = {block.tag, block.length};

        memcpy_s(cursor, remaining, block_header, sizeof(block_header));
        remaining -= sizeof(block_header);
        cursor += sizeof(block_header);
        memcpy_s(cursor, remaining, block.data, block.length);
        remaining -= align_dword(block.length);
        cursor += align_dword(block.length);
    }
}

//
// Original 0x2cf50.  Size of the service tag 3 response: the command 0x1b
// size of the tag itself plus the blocks appended by 0x2c960.  The device
// certificate and labeling CA file are read (and released) only to learn
// their lengths.
//
static uint32_t service_tag3_size(ServiceTag *self, uint32_t selector)
{
    uint32_t size = align_dword(service_tag_size(self, selector));
    DevCert cert(self->channel);
    uint32_t length = 0;

    size += align_dword(devcert_signature_size(&cert));
    delete[] devcert_read_payload(&cert, &length);
    size += align_dword(length);
    delete[] devcert_read_labeling_ca(&cert, &length);
    size += align_dword(length) + SERVICE_TAG3_BLOCK_HEADERS;

    return size;
}

}

using namespace npetsec;

//
// Original 0x1c1a0.
//
extern "C" NPETSEC_STATUS NPETSEC_ReadServiceTag(
    const void *backend_data, uint32_t backend_length, void *tag, uint32_t *length)
{
    return boundary([&]() {
        enter_export("NPETSEC_ReadServiceTag");

        if (!backend_data) {
            throw Error(30002, "backEndData is null.");
        }

        if (!tag) {
            throw Error(30002, "serviceTag is null.");
        }

        if (!length) {
            throw Error(30002, "ServiceTagLength is null.");
        }

        ServiceTag context(g_channel);
        uint32_t count = *length;
        service_tag_read(&context, backend_data, backend_length, tag, &count);
        *length = count;
    });
}

//
// Original 0x1c320.
//
extern "C" NPETSEC_STATUS NPETSEC_ReadServiceTagSize(uint32_t selector, uint32_t *length)
{
    return boundary([&]() {
        enter_export("NPETSEC_ReadServiceTagSize");

        if (!length) {
            throw Error(30002, "ServiceTagLength is null.");
        }

        ServiceTag context(g_channel);
        *length = service_tag_size(&context, selector);
    });
}

//
// NPETSEC_ReadServiceTag3 (original 0x164f4).  Unlike the legacy service
// tag export, the original validates none of its pointers.
//

extern "C" NPETSEC_STATUS NPETSEC_ReadServiceTag3(
    const void *backend_data, uint32_t backend_length, void *tag, uint32_t *length)
{
    return boundary([&]() {
        enter_export("NPETSEC_ReadServiceTag3");

        ServiceTag context(g_channel);
        service_tag3_read(&context,
                          backend_data,
                          backend_length,
                          SERVICE_TAG3_SIGN_CONTEXT,
                          SERVICE_TAG3_SIGN_FLAGS,
                          SERVICE_TAG3_SIGN_TAG,
                          0,
                          tag,
                          length);
    });
}

//
// NPETSEC_ReadServiceTag3Size (original 0x165fc).
//

extern "C" NPETSEC_STATUS NPETSEC_ReadServiceTag3Size(uint32_t selector, uint32_t *length)
{
    return boundary([&]() {
        enter_export("NPETSEC_ReadServiceTag3Size");

        ServiceTag context(g_channel);
        *length = service_tag3_size(&context, selector);
    });
}
