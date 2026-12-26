//
// mirrorlink.cpp
//
// MirrorLink sign-digest requests: the driver signs a caller digest with
// the MirrorLink key whose ASED blob is DPP item 14
// (\MMO\certs\mirlink.bin); the reply is followed by the manufacturer
// sub-CA certificate selected by that blob.
//
// Original object 0x7904/0x7bc0: {LogContext "MirrorLink", borrowed channel}.
//

#include "devcert.h"
#include "lifecycle_internal.h"

#include <stdio.h>
#include <string.h>
#include <memory>

namespace npetsec {

namespace {

#define DRIVER_COMMAND_MIRRORLINK_SIGN 0x26

#define DPP_MIRRORLINK_ASED "\\MMO\\certs\\mirlink.bin"

#define MIRRORLINK_ASED_MINIMUM      0x18
#define MIRRORLINK_DIGEST_INFO_SIZE  0x40
#define MIRRORLINK_DIGEST_SIZE       0x14
#define MIRRORLINK_SIZE_OVERHEAD     0x918

//
// Command 0x26 request: {USHORT, BYTE, BYTE, DWORD, 64-byte digest info,
// 20-byte digest, DWORD ASED length, DWORD result capacity, ASED blob} in
// ASED + 0x67 bytes (three unwritten heap tail bytes).
//

#define REQUEST_DIGEST_INFO_OFFSET 0x08
#define REQUEST_DIGEST_OFFSET      0x48
#define REQUEST_ASED_LENGTH_OFFSET 0x5c
#define REQUEST_CAPACITY_OFFSET    0x60
#define REQUEST_ASED_OFFSET        0x64
#define REQUEST_SLACK              0x67

enum ManufacturerCa : uint32_t {
    ManufacturerCaPrimary   = 0,
    ManufacturerCaSecondary = 1,
};

struct MirrorLink {
    LogContext log;
    Channel *channel;
    explicit MirrorLink(Channel *transport) : log("MirrorLink"), channel(transport) {}
};

//
// Original 0x1444c: the manufacturer CA id is the top byte of the ASED
// DWORD at offset 0x14.
//
uint32_t mirrorlink_ca_id(MirrorLink *, const unsigned char *ased, uint32_t length)
{
    if (length < MIRRORLINK_ASED_MINIMUM) {
        char message[100];
        sprintf_s(message, "MirrorLink ased data too small (%d bytes.)", length);
        throw Error(30002, message);
    }

    uint32_t word;
    memcpy(&word, ased + 0x14, sizeof(word));
    return word >> 24;
}

//
// Original 0x145fc: read a whole sub-CA file (Error 30003 on failure).
//
unsigned char *mirrorlink_read_sub_ca_file(const char *path, uint32_t *length)
{
    static const FileErrorTexts texts = {
        "Unable to read file: %d",
        "Unable to read file: %d",
        "Unable to read file: %d",
    };

    return read_whole_file(path, length, 30003, texts);
}

//
// Original 0x144a4: manufacturer sub-CA certificate for a CA id.
//
unsigned char *mirrorlink_read_sub_ca(MirrorLink *, uint32_t ca, uint32_t *length)
{
    if (ca != ManufacturerCaPrimary && ca != ManufacturerCaSecondary) {
        char message[100];
        sprintf_s(message, "Unsupported manufacturer CA ID: %d", ca);
        throw Error(30002, message);
    }

    return mirrorlink_read_sub_ca_file(ca == ManufacturerCaPrimary
                            ? "C:\\Programs\\CommonFiles\\OEM\\Public\\Security\\mirlink_subca.bin"
                            : "C:\\Programs\\CommonFiles\\OEM\\Public\\Security\\mirlink_subca2.bin",
                        length);
}

//
// Original 0x13f50.  The CA id is checked before the driver request; the
// signature reply is copied with memcpy_s bounded by the capacity, then
// the sub-CA certificate is appended behind it.
//
void mirrorlink_sign(MirrorLink *link, uint16_t parameter0, uint8_t parameter1, uint8_t parameter2,
                     uint32_t parameter3, const void *digest_info, const void *digest,
                     uint32_t *result_length, void *result)
{
    const uint32_t ased_length = dpp_file_size(link->channel, DPP_MIRRORLINK_ASED);
    const uint32_t request_size = ased_length + REQUEST_SLACK;
    std::unique_ptr<unsigned char[]> request(new unsigned char[request_size]);
    unsigned char *packet = request.get();

    memcpy(packet, &parameter0, sizeof(parameter0));
    packet[2] = parameter1;
    packet[3] = parameter2;
    memcpy(packet + 4, &parameter3, sizeof(parameter3));
    memcpy_s(packet + REQUEST_DIGEST_INFO_OFFSET, MIRRORLINK_DIGEST_INFO_SIZE, digest_info,
             MIRRORLINK_DIGEST_INFO_SIZE);
    memcpy_s(packet + REQUEST_DIGEST_OFFSET, MIRRORLINK_DIGEST_SIZE, digest,
             MIRRORLINK_DIGEST_SIZE);
    memcpy(packet + REQUEST_ASED_LENGTH_OFFSET, &ased_length, sizeof(ased_length));
    dpp_read_file(link->channel, DPP_MIRRORLINK_ASED, 0, packet + REQUEST_ASED_OFFSET, ased_length);
    memcpy(packet + REQUEST_CAPACITY_OFFSET, result_length, sizeof(*result_length));

    const uint32_t reply_size = *result_length + 7;
    std::unique_ptr<unsigned char[]> reply(new unsigned char[reply_size]);
    const uint32_t ca = mirrorlink_ca_id(link, packet + REQUEST_ASED_OFFSET, ased_length);

    link->channel->vtable->execute(link->channel, DRIVER_COMMAND_MIRRORLINK_SIGN, packet,
                                   request_size, reply.get(), reply_size);

    uint32_t signed_length;

    memcpy(&signed_length, reply.get(), sizeof(signed_length));
    memcpy_s(result, *result_length, reply.get() + 4, signed_length);

    uint32_t certificate_length = 0;
    std::unique_ptr<unsigned char[]> certificate(mirrorlink_read_sub_ca(link, ca, &certificate_length));

    if (*result_length - signed_length < certificate_length) {
        throw Error(20010, "Too small buffer for mirror link sign digest result.");
    }

    memcpy_s(static_cast<unsigned char *>(result) + signed_length, *result_length - signed_length,
             certificate.get(), certificate_length);
    *result_length = signed_length + certificate_length;
}

//
// Original 0x1428c: result size = sub-CA certificate + 0x918.
//
uint32_t mirrorlink_signature_size(MirrorLink *link)
{
    const uint32_t ased_length = dpp_file_size(link->channel, DPP_MIRRORLINK_ASED);
    std::unique_ptr<unsigned char[]> ased(new unsigned char[ased_length]);

    dpp_read_file(link->channel, DPP_MIRRORLINK_ASED, 0, ased.get(), ased_length);

    const uint32_t ca = mirrorlink_ca_id(link, ased.get(), ased_length);
    uint32_t certificate_length = 0;

    delete[] mirrorlink_read_sub_ca(link, ca, &certificate_length);
    return certificate_length + MIRRORLINK_SIZE_OVERHEAD;
}

}

}

using namespace npetsec;

//
// NPETSEC_GetMirLinkSignDigestResult (original 0x182d4).  digest_info (64
// bytes) and digest (20 bytes) are not validated; *result_length is the
// capacity in and the length out.
//

extern "C" NPETSEC_STATUS NPETSEC_GetMirLinkSignDigestResult(
    uint16_t parameter0, uint8_t parameter1, uint8_t parameter2, uint32_t parameter3,
    const void *digest_info, const void *digest, void *result, uint32_t *result_length)
{
    return boundary([&]() {
        enter_export("NPETSEC_GetMirLinkSignDigestResult");

        if (!result) {
            throw Error(30002, "result is null.");
        }

        if (!result_length) {
            throw Error(30002, "resultSize is null.");
        }

        MirrorLink link(g_channel);
        mirrorlink_sign(&link, parameter0, parameter1, parameter2, parameter3, digest_info, digest,
                        result_length, result);
    });
}

//
// NPETSEC_GetMirLinkSignDigestResultSize (original 0x1842c).  It takes the
// same six request arguments as the result export but reads only the
// seventh, the size pointer.
//

extern "C" NPETSEC_STATUS NPETSEC_GetMirLinkSignDigestResultSize(
    uint16_t, uint8_t, uint8_t, uint32_t, const void *, const void *, uint32_t *size)
{
    return boundary([&]() {
        enter_export("NPETSEC_GetMirLinkSignDigestResultSize");

        if (!size) {
            throw Error(30002, "size is null.");
        }

        MirrorLink link(g_channel);
        *size = mirrorlink_signature_size(&link);
    });
}
