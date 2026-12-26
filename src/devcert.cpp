//
// devcert.cpp
//
// Device certificate (DPP item 13, \MMO\certs\devcert.bin), the labeling CA
// certificate file and the driver signature over the device certificate.
//

#include "devcert.h"
#include "ased_internal.h"
#include "dpp_internal.h"
#include "driver_api.h"
#include "lifecycle_internal.h"

#include <stdio.h>
#include <string.h>
#include <memory>

namespace npetsec {

#define DRIVER_COMMAND_DEVCERT_SIGN      0x31
#define DRIVER_COMMAND_DEVCERT_SIGN_SIZE 0x34
#define DRIVER_COMMAND_DEVCERT_VERIFY    0x2f
#define DRIVER_COMMAND_DEVCERT_VALIDATE  0x30

#define DPP_DEVICE_CERTIFICATE "\\MMO\\certs\\devcert.bin"
#define LABELING_CA_CERTIFICATE \
    "\\Programs\\CommonFiles\\OEM\\Public\\Security\\LabelingCA_cert.der"

//
// Device certificate container header: {DWORD reserved, DWORD length}
// followed by the certificate itself.
//

#define DEVCERT_HEADER_SIZE 8

//
// devcert_signature_size - size of the driver signature (original 0x10010988).
//
// Command 0x34 has no request; the 4-byte reply is returned as is, so an
// untouched reply yields the checked image's 0xCCCCCCCC stack fill.
//

uint32_t devcert_signature_size(DevCert *cert)
{
    uint32_t size = 0xccccccccu;

    cert->channel->vtable->execute(cert->channel, DRIVER_COMMAND_DEVCERT_SIGN_SIZE, 0, 0, &size,
                                   sizeof(size));

    return size;
}

//
// devcert_sign - driver signature over the device certificate (original
// 0x1001078c).
//
// The whole DPP device certificate is read first.  The command 0x31
// request is {four caller parameters, DWORD signature capacity, DWORD
// certificate length, certificate} in certificate + 0x1b bytes (three
// unwritten heap tail bytes are transmitted); the reply is {DWORD length,
// data} in capacity + 7 bytes and is copied with memcpy_s bounded by the
// caller's capacity.
//

void devcert_sign(DevCert *cert, uint32_t parameter0, uint32_t parameter1, uint32_t parameter2,
                  uint32_t parameter3, void *signature, uint32_t *signature_length)
{
    const uint32_t certificate_length = dpp_file_size(cert->channel, DPP_DEVICE_CERTIFICATE);
    std::unique_ptr<unsigned char[]> certificate(new unsigned char[certificate_length]);

    dpp_read_file(cert->channel, DPP_DEVICE_CERTIFICATE, 0, certificate.get(), certificate_length);

    const uint32_t request_size = certificate_length + 0x1b;
    const uint32_t reply_size = *signature_length + 7;
    std::unique_ptr<unsigned char[]> request(new unsigned char[request_size]);
    std::unique_ptr<unsigned char[]> reply(new unsigned char[reply_size]);
    const uint32_t header[6] = {parameter0, parameter1, parameter2, parameter3,
                                *signature_length, certificate_length};

    memcpy(request.get(), header, sizeof(header));
    memcpy_s(request.get() + sizeof(header), certificate_length, certificate.get(),
             certificate_length);

    cert->channel->vtable->execute(cert->channel, DRIVER_COMMAND_DEVCERT_SIGN, request.get(),
                                   request_size, reply.get(), reply_size);

    uint32_t length;

    memcpy(&length, reply.get(), sizeof(length));
    memcpy_s(signature, *signature_length, reply.get() + 4, length);
    *signature_length = length;
}

//
// Whole-file reader shared by the certificate helpers (originals 0x10d1c
// and 0x145fc differ only in their error code and texts).  ReadFile's
// BOOL is not checked; only the transferred byte count is.  The buffer is
// new[] memory owned by the caller.
//

unsigned char *read_whole_file(const char *path, uint32_t *length, int32_t code,
                               const FileErrorTexts &texts)
{
    char message[100];
    HANDLE file = driver_api.create_file(path, GENERIC_READ, 0, 0, OPEN_EXISTING,
                                         FILE_ATTRIBUTE_NORMAL, 0);

    if (file == INVALID_HANDLE_VALUE) {
        sprintf_s(message, texts.open, driver_api.last_error());
        throw Error(code, message);
    }

    *length = driver_api.file_size(file, 0);

    if (*length == INVALID_FILE_SIZE) {
        driver_api.close(file);
        sprintf_s(message, texts.size, driver_api.last_error());
        throw Error(code, message);
    }

    std::unique_ptr<unsigned char[]> data(new unsigned char[*length]);
    DWORD transferred = 0;

    driver_api.read_file(file, data.get(), *length, &transferred, 0);
    driver_api.close(file);

    if (transferred != *length) {
        sprintf_s(message, texts.read, driver_api.last_error());
        throw Error(code, message);
    }

    return data.release();
}

//
// read_certificate_file - read a whole certificate file (original 0x10010d1c).
//

static unsigned char *read_certificate_file(const char *path, uint32_t *length)
{
    static const FileErrorTexts texts = {
        "Unable to open certificate file (%d)",
        "Unable to determine certificate file size (%d)",
        "Unable to read certificate file (%d)",
    };

    return read_whole_file(path, length, 20002, texts);
}

//
// devcert_read_labeling_ca - labeling CA certificate file contents (original
// 0x10010754; the path is the global at 0x10085010).
//

unsigned char *devcert_read_labeling_ca(DevCert *, uint32_t *length)
{
    return read_certificate_file(LABELING_CA_CERTIFICATE, length);
}

//
// devcert_read_payload - device certificate payload (original 0x100105fc).
//
// The DPP item is read whole; its declared payload length (DWORD at +4)
// must fit behind the 8-byte header and the payload is then moved to the
// start of the same buffer, which is returned (new[] memory).
//

unsigned char *devcert_read_payload(DevCert *cert, uint32_t *length)
{
    const uint32_t size = dpp_file_size(cert->channel, DPP_DEVICE_CERTIFICATE);
    std::unique_ptr<unsigned char[]> data(new unsigned char[size]);

    dpp_read_file(cert->channel, DPP_DEVICE_CERTIFICATE, 0, data.get(), size);
    memcpy(length, data.get() + 4, sizeof(*length));

    //
    // Unsigned, as in the original: a container shorter than its header
    // wraps around and is not rejected here.
    //

    if (size - DEVCERT_HEADER_SIZE < *length) {
        char message[100];

        sprintf_s(message, "Invalid size of device certificate (%d)", *length);
        throw Error(10001, message);
    }

    memmove_s(data.get(), size, data.get() + DEVCERT_HEADER_SIZE, *length);
    return data.release();
}

//
// devcert_store_ased - store the device certificate ASED payload (original
// 0x10011458).
//
// The payload is validated by the driver (command 0x30, length-prefixed;
// the last three request bytes are transmitted as allocated) and stored as
// \MMO\certs\devcert.bin.
//

void devcert_store_ased(DevCert *cert, const void *payload, uint32_t length)
{
    const uint32_t request_size = length + 7;
    std::unique_ptr<unsigned char[]> request(new unsigned char[request_size]);
    memcpy(request.get(), &length, sizeof(length));
    memcpy_s(request.get() + 4, length, payload, length);
    cert->channel->vtable->execute(cert->channel, DRIVER_COMMAND_DEVCERT_VALIDATE, request.get(), request_size, 0, 0);
    LogContext dpp("Dpp");
    dpp_write(cert->channel, DPP_DEVICE_CERTIFICATE, payload, length, DppWriteReplace);
}

//
// bytes_to_bigint - big-endian byte string to a little-endian array of 16-bit
// digits preceded by its digit count (original 0x10035e94).  Leading zero
// digits are trimmed from the count.
//

uint32_t bytes_to_bigint(uint16_t *number, const unsigned char *data, uint32_t length)
{
    if (!number || !data) {
        return BIGINT_INVALID_ARGUMENT;
    }

    if (length > BIGINT_MAX_BYTES) {
        return BIGINT_TOO_LARGE;
    }

    if (!length) {
        number[0] = 0;
        return BIGINT_SUCCESS;
    }

    number[0] = static_cast<uint16_t>((length - 1) / 2 + 1);
    memset(number + 1, 0, number[0] * sizeof(uint16_t));

    //
    // Byte index counted from the least significant end: odd indices are
    // the high byte of their digit.
    //

    for (int32_t index = static_cast<int32_t>(length - 1); index >= 0; --index) {
        number[(index >> 1) + 1] ^= static_cast<uint16_t>(*data++ << ((index & 1) * 8));
    }

    while (number[0] && !number[number[0]]) {
        --number[0];
    }

    return BIGINT_SUCCESS;
}

//
// rsaEncryption algorithm identifier (OID 1.2.840.113549.1.1.1, original
// data 0x100722a4).
//

static const unsigned char RSA_ENCRYPTION_OID[9] = {0x2a, 0x86, 0x48, 0x86, 0xf7,
                                                    0x0d, 0x01, 0x01, 0x01};

#define DER_TAG_INTEGER    0x02
#define DER_TAG_BIT_STRING 0x03
#define DER_TAG_NULL       0x05
#define DER_TAG_SEQUENCE   0x30

static void certificate_too_short(int32_t remaining)
{
    if (remaining < 1) {
        throw Error(30002, "Certificate too short.");
    }
}

static void expect_element(unsigned char found, unsigned char expected)
{
    if (found != expected) {
        char message[100];
        sprintf_s(message, "Unexpected element found in certificate (%2.2x != %2.2x)", found,
                  expected);
        throw Error(30002, message);
    }
}

//
// devcert_parse_rsa_key - RSA public key of a DER certificate (original
// 0x10010e6c).
//
// Not a DER parser: the first rsaEncryption OID is located and the fixed
// layout behind it is walked, assuming two-byte (0x82) lengths for the
// BIT STRING, SEQUENCE and modulus INTEGER, a one-byte exponent length,
// an optional NULL parameter and optional leading zero bytes.  Every step
// requires at least one byte to remain.  Returns the new[] modulus (its
// leading zero dropped) and the exponent.
//
// As in the original, the modulus is deleted under a catch (...) that
// rethrows, and the oversized-exponent path deletes it explicitly before
// throwing inside that try as well: that path frees the block twice.
//

static unsigned char *devcert_parse_rsa_key(DevCert *, const unsigned char *certificate, uint32_t length,
                                            uint32_t *modulus_length, uint32_t *exponent)
{
    uint32_t offset;

    for (offset = 0; offset < length; ++offset) {
        uint32_t matched = 0;

        while (matched < sizeof(RSA_ENCRYPTION_OID) && offset + matched < length &&
               certificate[offset + matched] == RSA_ENCRYPTION_OID[matched]) {
            ++matched;
        }

        if (matched == sizeof(RSA_ENCRYPTION_OID)) {
            break;
        }
    }

    if (offset == length) {
        throw Error(30002, "Public key not found in certificate.");
    }

    const unsigned char *cursor = certificate + offset + sizeof(RSA_ENCRYPTION_OID);
    int32_t remaining = static_cast<int32_t>(length - (offset + sizeof(RSA_ENCRYPTION_OID)));
    certificate_too_short(remaining);

    if (*cursor == DER_TAG_NULL) {
        cursor += 2;
        remaining -= 2;
        certificate_too_short(remaining);
    }

    //
    // BIT STRING 03 82 hi lo, then its unused-bits byte when zero.
    //

    expect_element(*cursor, DER_TAG_BIT_STRING);
    certificate_too_short(remaining - 4);

    if (cursor[4] == 0) {
        cursor += 5;
        remaining -= 5;
        certificate_too_short(remaining);
    } else {
        cursor += 4;
        remaining -= 4;
    }

    //
    // SEQUENCE 30 82 hi lo, modulus INTEGER 02 82 hi lo, then an optional
    // leading zero byte.
    //

    expect_element(*cursor, DER_TAG_SEQUENCE);
    certificate_too_short(remaining - 4);
    expect_element(cursor[4], DER_TAG_INTEGER);
    certificate_too_short(remaining - 6);
    *modulus_length = static_cast<uint32_t>(cursor[6]) << 8;
    cursor += 7;
    remaining -= 7;
    certificate_too_short(remaining);
    *modulus_length += *cursor;
    certificate_too_short(remaining - 1);

    if (cursor[1] == 0) {
        cursor += 2;
        remaining -= 2;
        certificate_too_short(remaining);
        --*modulus_length;
    } else {
        cursor += 1;
        remaining -= 1;
    }

    const unsigned char *modulus_data = cursor;
    unsigned char *modulus = new unsigned char[*modulus_length];

    try {
        cursor += *modulus_length;
        remaining -= static_cast<int32_t>(*modulus_length);
        certificate_too_short(remaining);
        memcpy_s(modulus, *modulus_length, modulus_data, *modulus_length);

        //
        // Exponent INTEGER 02 len value.
        //

        expect_element(*cursor, DER_TAG_INTEGER);
        cursor += 1;
        remaining -= 1;
        certificate_too_short(remaining);
        const int32_t exponent_length = *cursor;
        cursor += 1;
        remaining -= 1;
        certificate_too_short(remaining);

        if (exponent_length > 4) {
            char message[100];

            delete[] modulus;
            sprintf_s(message, "Too large exponent found in certificate (%d)", exponent_length);
            throw Error(30002, message);
        }

        const unsigned char *exponent_data = cursor;
        cursor += exponent_length;
        remaining -= exponent_length;
        certificate_too_short(remaining);

        //
        // Big endian; the last byte is always added, so a zero-length
        // exponent still reads one byte.
        //

        *exponent = 0;

        for (int32_t index = exponent_length - 1; index >= 1; --index) {
            *exponent += static_cast<uint32_t>(*exponent_data++) << (index * 8);
        }

        *exponent += *exponent_data;
    } catch (...) {
        delete[] modulus;
        throw;
    }

    return modulus;
}

//
// Public key block of command 0x2f: the exponent, then the modulus as a
// counted array of 16-bit digits (original 0x118-byte stack block, zeroed
// behind the exponent).
//

#define DEVCERT_KEY_SIZE           0x118
#define DEVCERT_KEY_MODULUS_OFFSET 6

//
// devcert_verify - verify the device certificate against the labeling CA
// (original 0x100109ec).
//
// The whole DPP device certificate (container header included) and the
// labeling CA public key are sent with command 0x2f as {key block, DWORD
// certificate length, certificate} in certificate + 0x11f bytes (three
// unwritten heap tail bytes are transmitted).  The driver's 4-byte reply
// must be 1; an untouched reply keeps the checked image's 0xCC fill.
//

uint32_t devcert_verify(DevCert *cert)
{
    const uint32_t certificate_length = dpp_file_size(cert->channel, DPP_DEVICE_CERTIFICATE);
    std::unique_ptr<unsigned char[]> certificate(new unsigned char[certificate_length]);
    dpp_read_file(cert->channel, DPP_DEVICE_CERTIFICATE, 0, certificate.get(), certificate_length);

    //
    // "Reading the label cert."
    //

    uint32_t ca_length = 0;
    std::unique_ptr<unsigned char[]> ca(read_certificate_file(LABELING_CA_CERTIFICATE, &ca_length));

    //
    // "Converting the devCA to public RSA key format"
    //

    uint32_t exponent = 0;
    uint32_t modulus_length = 0;
    std::unique_ptr<unsigned char[]> modulus(
        devcert_parse_rsa_key(cert, ca.get(), ca_length, &modulus_length, &exponent));

    uint16_t key[DEVCERT_KEY_SIZE / sizeof(uint16_t)];
    memset(key, 0, sizeof(key));
    memcpy(key, &exponent, sizeof(exponent));

    const uint32_t status = bytes_to_bigint(key + DEVCERT_KEY_MODULUS_OFFSET / sizeof(uint16_t),
                                            modulus.get(), modulus_length);

    if (status != BIGINT_SUCCESS) {
        char message[100];
        sprintf_s(message, "Unable to convert cert modulus to big int: %d",
                  static_cast<int32_t>(status));
        throw Error(30002, message);
    }

    const uint32_t request_size = certificate_length + DEVCERT_KEY_SIZE + 7;
    std::unique_ptr<unsigned char[]> request(new unsigned char[request_size]);
    memcpy(request.get() + DEVCERT_KEY_SIZE, &certificate_length, sizeof(certificate_length));
    memcpy_s(request.get() + DEVCERT_KEY_SIZE + 4, certificate_length, certificate.get(),
             certificate_length);
    memcpy_s(request.get(), DEVCERT_KEY_SIZE, key, DEVCERT_KEY_SIZE);

    uint32_t verified = 0xccccccccu;
    cert->channel->vtable->execute(cert->channel, DRIVER_COMMAND_DEVCERT_VERIFY, request.get(),
                                   request_size, &verified, sizeof(verified));

    return verified == 1;
}

}
