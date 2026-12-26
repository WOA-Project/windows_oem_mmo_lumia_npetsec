//
// OBC (one-time bound credential) requests through the security driver
// (command 0x1d).
//
// Original object 0x6f74/0x7b14: {LogContext "Obc", borrowed channel}.
//

#include "devcert.h"
#include <stdio.h>
#include <string.h>
#include <memory>

namespace npetsec {

namespace {

#define DRIVER_COMMAND_OBC 0x1d
#define OBC_SELECTION_LAST 7

//
// Parameters of the device-certificate signature for the SKAE certificate
// (the tag reads "CBO" in memory).
//

#define OBC_SKAE_SIGN_CONTEXT 0xdead2d00u
#define OBC_SKAE_SIGN_FLAGS   0x80u
#define OBC_SKAE_SIGN_TAG     0x004f4243u

struct Obc {
    LogContext log;
    Channel *channel;
    explicit Obc(Channel *transport) : log("Obc"), channel(transport) {}
};

//
// Original 0x2205c.  The request is {DWORD PA selection 0..7, DWORD input
// bytes, DWORD response capacity, input} in a buffer of input + 15 bytes;
// the reply is {DWORD length, data} in *response_length + 7 bytes.  The
// response is copied with memcpy_s bounded by the caller's capacity.
//
void obc_execute(Obc *obc, uint32_t selection, const void *input, uint32_t input_length,
                 void *response, uint32_t *response_length)
{
    //
    // "Performing OBC request"
    //

    const uint32_t request_size = input_length + 0xf;
    const uint32_t reply_size = *response_length + 7;
    std::unique_ptr<unsigned char[]> request(new unsigned char[request_size]);
    std::unique_ptr<unsigned char[]> reply(new unsigned char[reply_size]);

    if (selection > OBC_SELECTION_LAST) {
        char message[100];
        sprintf_s(message, "Unsupported OBC PA selection: %d", selection);
        throw Error(30002, message);
    }

    const uint32_t header[3] = {selection, input_length, *response_length};
    memcpy(request.get(), header, sizeof(header));
    memcpy_s(request.get() + sizeof(header), input_length, input, input_length);
    obc->channel->vtable->execute(obc->channel, DRIVER_COMMAND_OBC, request.get(), request_size,
                                  reply.get(), reply_size);
    uint32_t length;
    memcpy(&length, reply.get(), sizeof(length));
    memcpy_s(response, *response_length, reply.get() + 4, length);
    *response_length = length;
}

//
// Original 0x21ba4.  OBC SKAE certificate: the driver signature over the
// device certificate, then {0xa0, length} and the device certificate
// payload, then {0xb0, length} and the labeling CA certificate, each
// block padded to a DWORD multiple.  The caller's buffer is zeroed over
// its whole capacity first.
//
void obc_compose_certificate(Obc *obc, void *certificate, uint32_t *length)
{
    DevCert cert(obc->channel);
    uint32_t signature_length = devcert_signature_size(&cert);
    std::unique_ptr<unsigned char[]> signature(new unsigned char[signature_length]);

    devcert_sign(&cert, OBC_SKAE_SIGN_CONTEXT, OBC_SKAE_SIGN_FLAGS, OBC_SKAE_SIGN_TAG, 0,
                 signature.get(), &signature_length);

    uint32_t labeling_length = 0;
    std::unique_ptr<unsigned char[]> labeling(devcert_read_labeling_ca(&cert, &labeling_length));
    uint32_t device_length = 0;
    std::unique_ptr<unsigned char[]> device(devcert_read_payload(&cert, &device_length));
    uint32_t remaining = align_dword(signature_length) + align_dword(labeling_length) +
                         align_dword(device_length) + 0x10;

    if (*length < remaining) {
        char message[100];
        sprintf_s(message, "Too small buffer for the obc skae cert (%d bytes required).",
                  remaining);
        throw Error(20010, message);
    }

    memset(certificate, 0, *length);
    *length = remaining;

    unsigned char *cursor = static_cast<unsigned char *>(certificate);

    memcpy_s(cursor, remaining, signature.get(), signature_length);
    remaining -= align_dword(signature_length);
    cursor += align_dword(signature_length);

    uint32_t header[2] = {DevCertBlockDeviceCert, device_length};

    memcpy_s(cursor, remaining, header, sizeof(header));
    remaining -= sizeof(header);
    cursor += sizeof(header);
    memcpy_s(cursor, remaining, device.get(), device_length);
    remaining -= align_dword(device_length);
    cursor += align_dword(device_length);

    header[0] = DevCertBlockLabelingCa;
    header[1] = labeling_length;
    memcpy_s(cursor, remaining, header, sizeof(header));
    remaining -= sizeof(header);
    cursor += sizeof(header);
    memcpy_s(cursor, remaining, labeling.get(), labeling_length);
}

//
// Original 0x21f58.  Size of the certificate composed by 0x21ba4; the
// device certificate and the labeling CA file are read (and released)
// only to learn their lengths.
//
uint32_t obc_certificate_size(Obc *obc)
{
    DevCert cert(obc->channel);
    uint32_t size = align_dword(devcert_signature_size(&cert));
    uint32_t length = 0;

    delete[] devcert_read_payload(&cert, &length);
    size += align_dword(length);
    delete[] devcert_read_labeling_ca(&cert, &length);
    size += align_dword(length) + 0x10;

    return size;
}

}

}

using namespace npetsec;

//
// Original 0x1c030.
//
extern "C" NPETSEC_STATUS NPETSEC_ObcRequest(uint32_t selection, const void *input,
                                             uint32_t input_length, void *response,
                                             uint32_t *response_length)
{
    return boundary([&]() {
        enter_export("NPETSEC_ObcRequest");

        if (!input) {
            throw Error(30002, "dataIn is null.");
        }

        if (!response) {
            throw Error(30002, "response is null.");
        }

        if (!response_length) {
            throw Error(30002, "responseLength is null.");
        }

        Obc obc(g_channel);
        obc_execute(&obc, selection, input, input_length, response, response_length);
    });
}

//
// NPETSEC_ObcSkaeCertCreate (original 0x1eef4).  Neither pointer is
// validated by the original.
//

extern "C" NPETSEC_STATUS NPETSEC_ObcSkaeCertCreate(void *certificate, uint32_t *length)
{
    return boundary([&]() {
        enter_export("NPETSEC_ObcSkaeCertCreate");

        Obc obc(g_channel);
        obc_compose_certificate(&obc, certificate, length);
    });
}

//
// NPETSEC_ObcSkaeCertSize (original 0x1efd0).
//

extern "C" NPETSEC_STATUS NPETSEC_ObcSkaeCertSize(uint32_t *length)
{
    return boundary([&]() {
        enter_export("NPETSEC_ObcSkaeCertSize");

        Obc obc(g_channel);
        *length = obc_certificate_size(&obc);
    });
}
