//
// devcert.h
//
// Device certificate helpers (devcert.cpp) shared by the OBC SKAE
// certificate, service tag 3 and self-test code.
//

#ifndef NPETSEC_DEVCERT_H
#define NPETSEC_DEVCERT_H

#include "recovery_internal.h"

namespace npetsec {

//
// Device certificate helpers shared by the OBC SKAE certificate and the
// service tag 3 exports.
//
// Original object 0x3588/0x388c: {LogContext "DevCert", borrowed channel}.
//

struct DevCert {
    LogContext log;
    Channel *channel;
    explicit DevCert(Channel *transport) : log("DevCert"), channel(transport) {}
};

//
// Tag/length header placed in front of every block of a composed
// certificate response (original stack pair {tag, length}).
//

enum DevCertBlockTag : uint32_t {
    DevCertBlockSignature  = 0x90,
    DevCertBlockDeviceCert = 0xa0,
    DevCertBlockLabelingCa = 0xb0,
};

uint32_t devcert_signature_size(DevCert *cert);
void devcert_sign(DevCert *cert, uint32_t parameter0, uint32_t parameter1, uint32_t parameter2,
                  uint32_t parameter3, void *signature, uint32_t *signature_length);
unsigned char *devcert_read_labeling_ca(DevCert *cert, uint32_t *length);
unsigned char *devcert_read_payload(DevCert *cert, uint32_t *length);
uint32_t devcert_verify(DevCert *cert);

//
// Big-integer conversion of the RSA modulus and its results (original 0x35e94).
//

#define BIGINT_SUCCESS          2
#define BIGINT_TOO_LARGE        0x80000000u
#define BIGINT_INVALID_ARGUMENT 0x80000002u
#define BIGINT_MAX_BYTES        0x103

uint32_t bytes_to_bigint(uint16_t *number, const unsigned char *data, uint32_t length);

//
// Whole-file reader (CreateFileA / GetFileSize / ReadFile); every failure
// throws Error(code) with the matching text formatted with GetLastError.
//

struct FileErrorTexts {
    const char *open;
    const char *size;
    const char *read;
};

unsigned char *read_whole_file(const char *path, uint32_t *length, int32_t code,
                               const FileErrorTexts &texts);

//
// Original 0x8b08 / 0xaf48: lengths are padded to DWORD multiples.
//

inline uint32_t align_dword(uint32_t length)
{
    return (length + 3) & ~3u;
}

}

#endif
