//
// ASED (authenticated secure enrollment data) imports.
//
// An ASED message is a 16-byte type GUID, a DWORD and the payload.  The
// driver validates the payload (length-prefixed request, see ased_request)
// and the accepted data is stored in the DPP.
//

#include "ased_internal.h"
#include "crypto_hash.h"
#include "dpp_internal.h"
#include "lifecycle_internal.h"
#include "production_flags.h"
#include "qc_tz.h"
#include "ssd.h"
#include <memory>
#include <stdio.h>
#include <string.h>

namespace npetsec {

enum AsedCommand : uint32_t {
    AsedCommandValidatePvk = 0x0f,
    AsedCommandValidateSsd = 0x1e,
    AsedCommandValidateMirrorLink = 0x25,
    AsedCommandValidateDeviceCertificate = 0x30,
    AsedCommandDecrypt = 0x3f
};

//
// Payload type of the generic decryption command 0x3f.
//

enum AsedDataType : uint32_t {
    AsedDataHdcp2 = 1,
    AsedDataOpm = 2,
    AsedDataOvk = 3
};

//
// Provisioned-feature bit set after each successful import.
//

enum AsedFeatureBit : uint32_t {
    AsedFeatureSimlock = 3,
    AsedFeatureOvk = 4,
    AsedFeatureOpm = 5,
    AsedFeatureUefiCerts = 6,
    AsedFeatureHdcp2 = 7,
    AsedFeatureMirrorLink = 8,
    AsedFeatureSsd = 9,
    AsedFeaturePvk = 10,
    AsedFeatureDeviceCertificate = 11,
    AsedFeatureSuperDongle = 12,
    AsedFeatureHdcp2Rx = 0x17
};

//
// ASED type identifiers (original data 0x100465b8..0x10046658).
//

typedef unsigned char AsedType[16];

static const AsedType ASED_SIMLOCK = {0x00, 0x00, 0x10};
static const AsedType ASED_OVK = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
static const AsedType ASED_OPM = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02};
static const AsedType ASED_UEFI_CERTS = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x04};
static const AsedType ASED_HDCP2 = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10};
static const AsedType ASED_MIRRORLINK = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x20};
static const AsedType ASED_SSD = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x40};
static const AsedType ASED_HDCP2_RX = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x40, 0};
static const AsedType ASED_PVK = {0x00, 0x00, 0x00, 0x04};
static const AsedType ASED_DEVICE_CERTIFICATE = {0x00, 0x00, 0x00, 0x08};
static const AsedType ASED_SUPERDONGLE = {0x01};

#define DPP_ASED_HDCP2 "\\MMO\\Certs\\asedh.bin"
#define DPP_ASED_HDCP2_RX "\\MMO\\Certs\\asedhrx.bin"
#define DPP_HDCP_DATA "\\QCOM\\HDCPDATA.PROVISION"
#define DPP_HDCP_CEK "\\QCOM\\HDCPCEK.PROVISION"
#define DPP_SSD_KEYS_ASED "\\MMO\\certs\\devkeyas.bin"

#define DECRYPTED_HEADER_VERSION 0x14
#define OVK_HEADER_SIZE 0x18
#define HDCP2_HEADER_SIZE 0x1c
#define OPM_HEADER_SIZE 0x1c

#define SHA1_DIGEST_SIZE 0x14

#define DPP_PVK "\\Microsoft\\Microsoft.PVK"
#define DPP_MIRRORLINK "\\MMO\\certs\\mirlink.bin"

//
// Length-prefixed request {DWORD length, payload}; the heap block is
// length + 7 bytes and its last three bytes are transmitted as allocated
// (original).
//
static std::unique_ptr<unsigned char[]> ased_request(const void *data, uint32_t length,
                                                     uint32_t *request_size)
{
    *request_size = length + 7;
    std::unique_ptr<unsigned char[]> request(new unsigned char[*request_size]);
    memcpy(request.get(), &length, sizeof(length));
    memcpy_s(request.get() + 4, length, data, length);
    return request;
}

static uint32_t big_endian(const unsigned char *data)
{
    return (static_cast<uint32_t>(data[0]) << 24) | (static_cast<uint32_t>(data[1]) << 16) |
           (static_cast<uint32_t>(data[2]) << 8) | data[3];
}

//
// Original 0xda1c (and the inline copy in NPETSEC_ImportPVKAsed): the
// driver answers command 0x0f with a big-endian header {?, record offset,
// ?}; the record at that offset is a big-endian length and the PVK bytes,
// which replace the PVK DPP item.  Neither offset nor length is bounded
// (original).
//
static void import_pvk(Channel *channel, const void *data, uint32_t length)
{
    uint32_t request_size;
    std::unique_ptr<unsigned char[]> request = ased_request(data, length, &request_size);
    std::unique_ptr<unsigned char[]> reply(new unsigned char[length]);
    channel->vtable->execute(channel, AsedCommandValidatePvk, request.get(), request_size, reply.get(),
                             length);

    const unsigned char *record = reply.get() + big_endian(reply.get() + 4);
    const uint32_t pvk_length = big_endian(record);

    LogContext dpp("Dpp");
    dpp_write(channel, DPP_PVK, record + 4, pvk_length, DppWriteReplace);
}

static uint32_t dword_at(const unsigned char *data)
{
    uint32_t value;
    memcpy(&value, data, sizeof(value));
    return value;
}

//
// Original 0xee18: decrypt a payload of the given type (command 0x3f,
// request {type, length, capacity, data}, reply {length, data}).  The
// result replaces *length; the last three request bytes and the reply
// slack are transmitted as allocated.
//
static void ased_decrypt_payload(Ased *self, AsedDataType type, const void *data, uint32_t length,
                                 void *output, uint32_t *output_length)
{
    const uint32_t request_size = length + 0xf;
    const uint32_t reply_size = *output_length + 7;
    std::unique_ptr<unsigned char[]> request(new unsigned char[request_size]);
    const uint32_t header[3] = {type, length, *output_length};
    memcpy(request.get(), header, sizeof(header));
    memcpy_s(request.get() + sizeof(header), length, data, length);
    std::unique_ptr<unsigned char[]> reply(new unsigned char[reply_size]);
    self->channel->vtable->execute(self->channel, AsedCommandDecrypt, request.get(), request_size,
                                   reply.get(), reply_size);
    memcpy_s(output, *output_length, reply.get() + 4, dword_at(reply.get()));
    *output_length = dword_at(reply.get());
}

//
// Original 0xec64: SHA-1 digest in a new[] buffer.
//
static unsigned char *ased_sha1_digest(Ased *, const void *data, uint32_t length, uint32_t *size)
{
    char message[100];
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

    status = hash_update(context.get(), data, length);

    if (status != HASH_STATUS_SUCCESS) {
        sprintf_s(message, "Hash calculation failure (%x).", status);
        throw Error(10001, message);
    }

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

//
// Store data and its SHA-1 digest (each import stores the provisioned key
// and a hash of it under \MMO\Hashes).
//
static void store_with_hash(Ased *self, const char *path, const char *hash_path,
                            const unsigned char *data, uint32_t length)
{
    dpp_write(self->channel, path, data, length, DppWriteReplace);
    uint32_t digest_size = 0;
    std::unique_ptr<unsigned char[]> digest(ased_sha1_digest(self, data, length, &digest_size));
    dpp_write(self->channel, hash_path, digest.get(), digest_size, DppWriteReplace);
}

//
// Length-prefixed section {DWORD length, data} of a decrypted payload.
//
static uint32_t take_section(const unsigned char **cursor, uint32_t *remaining,
                             const char *header_error, const char *size_format)
{
    if (*remaining < 4) {
        throw Error(30002, header_error);
    }

    uint32_t length;
    memcpy_s(&length, sizeof(length), *cursor, sizeof(length));
    *cursor += 4;
    *remaining -= 4;

    if (*remaining < length) {
        char message[100];
        sprintf_s(message, size_format, static_cast<int32_t>(length));
        throw Error(30002, message);
    }

    return length;
}

//
// Common decrypted-payload header: at least header_size bytes and version
// 0 at offset 0x14.
//
static void check_header(const unsigned char *data, uint32_t length, uint32_t header_size,
                         const char *size_error, const char *version_format)
{
    if (length < header_size) {
        throw Error(30002, size_error);
    }

    const uint32_t version = dword_at(data + DECRYPTED_HEADER_VERSION);

    if (version != 0) {
        char message[100];
        sprintf_s(message, version_format, static_cast<int32_t>(version));
        throw Error(30002, message);
    }
}

//
// Original 0xe36c: OEM-signed OVK certificate.  The decrypted copy is
// zeroed on every path before the ASED itself is stored.
//
static void ased_store_ovk_certificate(Ased *self, const void *data, uint32_t length)
{
    std::unique_ptr<unsigned char[]> plain(new unsigned char[length]);
    uint32_t plain_length = length;
    ased_decrypt_payload(self, AsedDataOvk, data, length, plain.get(), &plain_length);

    try {
        if (plain_length < OVK_HEADER_SIZE) {
            throw Error(30002, "OVK ased too small for its header");
        }

        const unsigned char *cursor = plain.get() + OVK_HEADER_SIZE;
        uint32_t remaining = plain_length - OVK_HEADER_SIZE;
        const uint32_t version = dword_at(plain.get() + DECRYPTED_HEADER_VERSION);

        if (version != 0) {
            char message[100];
            sprintf_s(message, "Unsupported OVK ased data message version: %d",
                      static_cast<int32_t>(version));
            throw Error(30002, message);
        }

        const uint32_t certificate = take_section(
            &cursor, &remaining, "OVK ased too small for OVK certificate header",
            "OVK ased too small for OVK certificate (%d bytes expected)");
        LogContext dpp("Dpp");
        store_with_hash(self, "\\Microsoft\\OEMSigned.OVK", "\\MMO\\Hashes\\OEMSignedOVK.bin", cursor,
                        certificate);
    } catch (...) {
        memset(plain.get(), 0, length);
        throw;
    }

    memset(plain.get(), 0, length);
    LogContext dpp("Dpp");
    dpp_write(self->channel, "\\MMO\\Certs\\asedovk.bin", data, length, DppWriteReplace);
}

//
// Original 0xef34: OPM private key (wrapped by TrustZone) and public key.
// "OPM ased message successfully validated, result %d bytes"
//
static void ased_store_opm_keys(Ased *self, const void *data, uint32_t length)
{
    std::unique_ptr<unsigned char[]> plain(new unsigned char[length]);
    uint32_t plain_length = length;
    ased_decrypt_payload(self, AsedDataOpm, data, length, plain.get(), &plain_length);

    try {
        check_header(plain.get(), plain_length, OPM_HEADER_SIZE, "OPM ased too small for its header",
                     "Unsupported OPM ased data message version: %d");
        const unsigned char *cursor = plain.get() + OPM_HEADER_SIZE;
        uint32_t remaining = plain_length - OPM_HEADER_SIZE;
        uint32_t section = take_section(&cursor, &remaining,
                                        "OPM ased too small for OPM private key header",
                                        "OPM ased too small for OPM private key (%d bytes expected)");

        //
        // "Provisioning %d bytes of OPM private key"
        //

        QcTz tz;
        LogContext dpp("Dpp");
        uint32_t wrapped_length = 0;
        std::unique_ptr<unsigned char[]> wrapped(tz_wrap_opm_key(&tz, cursor, section, &wrapped_length));
        store_with_hash(self, "\\QCOM\\OPM_PRIV.PROVISION", "\\MMO\\Hashes\\OPM_PRIV.bin",
                        wrapped.get(), wrapped_length);
        cursor += section;
        remaining -= section;

        section = take_section(&cursor, &remaining, "OPM ased too small for OPM public key header",
                               "OPM ased too small for OPM public key (%d bytes expected)");

        //
        // "Provisioning %d bytes of OPM public key"
        //

        store_with_hash(self, "\\QCOM\\OPM_PUB.PROVISION", "\\MMO\\Hashes\\OPM_PUB.bin", cursor,
                        section);
    } catch (...) {
        memset(plain.get(), 0, length);
        throw;
    }

    memset(plain.get(), 0, length);
    LogContext dpp("Dpp");
    dpp_write(self->channel, "\\MMO\\Certs\\asedo.bin", data, length, DppWriteReplace);
}

//
// HDCP 2.x key set (transmitter or receiver): HDCP data and CEK, each
// wrapped by TrustZone and stored with its hash.
//
struct Hdcp2Variant {
    const char *other_ased;
    const char *conflict;
    const char *header_error;
    const char *version_format;
    const char *data_header_error;
    const char *data_size_format;
    const char *data_hash;
    const char *cek_header_error;
    const char *cek_size_format;
    const char *cek_hash;
    bool write_hdcp_core;
    const char *ased;
};

static const Hdcp2Variant hdcp2_transmitter = {
    DPP_ASED_HDCP2_RX,
    "Cannot provision HDCP2 TX keys over HDCP2 RX keys.",
    "HDCP2 ased too small for its header",
    "Unsupported HDCP2 ased data message version: %d",
    "HDCP2 ased too small for HDCP 2x data header",
    "HDCP2 ased too small for HDCP 2x data (%d bytes expected)",
    "\\MMO\\Hashes\\HDCPDATA.bin",
    "HDCP2 ased too small for HDCP CEK header",
    "HDCP2 ased too small for HDCP CEK (%d bytes expected)",
    "\\MMO\\Hashes\\HDCPCEK.bin",
    true,
    DPP_ASED_HDCP2
};

static const Hdcp2Variant hdcp2_receiver = {
    DPP_ASED_HDCP2,
    "Cannot provision HDCP2 RX keys over HDCP2 TX keys.",
    "HDCP2xRx ased too small for its header",
    "Unsupported HDCP2xRx ased data message version: %d",
    "HDCP2xRx ased too small for HDCP 2xRx data header",
    "HDCP2xRx ased too small for HDCP 2xRx data (%d bytes expected)",
    "\\MMO\\Hashes\\HDCP2XRXDATA.bin",
    "HDCP2XRX ased too small for HDCP2XRX CEK header",
    "HDCP2XRX ased too small for HDCP2XRX CEK (%d bytes expected)",
    "\\MMO\\Hashes\\HDCP2XRXCEK.bin",
    false,
    DPP_ASED_HDCP2_RX
};

//
// Original 0xfa74 (transmitter) / 0xf5c8 (receiver).  The keys of the
// other role must not be present: the size query of its ASED item must
// fail.  Any failure other than the conflict itself (30002) is swallowed,
// so a 30002 failure of the query is reported as well (original).  The
// transmitter additionally stores a single zero byte as hdcpcor.bin.
//
static void ased_store_hdcp2_keys(Ased *self, const Hdcp2Variant &variant, const void *data, uint32_t length)
{
    std::unique_ptr<unsigned char[]> plain(new unsigned char[length]);
    uint32_t plain_length = length;
    ased_decrypt_payload(self, AsedDataHdcp2, data, length, plain.get(), &plain_length);
    LogContext dpp("Dpp");

    try {
        dpp_file_size(self->channel, variant.other_ased);
        throw Error(30002, variant.conflict);
    } catch (const Error &error) {
        if (error.code == 30002) {
            throw;
        }
    }

    try {
        check_header(plain.get(), plain_length, HDCP2_HEADER_SIZE, variant.header_error,
                     variant.version_format);
        const unsigned char *cursor = plain.get() + HDCP2_HEADER_SIZE;
        uint32_t remaining = plain_length - HDCP2_HEADER_SIZE;
        uint32_t section = take_section(&cursor, &remaining, variant.data_header_error,
                                        variant.data_size_format);

        //
        // "Provisioning %d bytes of HDCP 2x data"
        //

        QcTz tz;
        uint32_t wrapped_length = 0;
        std::unique_ptr<unsigned char[]> wrapped(tz_wrap_hdcp_key(&tz, cursor, section, &wrapped_length));
        store_with_hash(self, DPP_HDCP_DATA, variant.data_hash, wrapped.get(), wrapped_length);
        cursor += section;
        remaining -= section;

        section = take_section(&cursor, &remaining, variant.cek_header_error,
                               variant.cek_size_format);

        //
        // "Provisioning %d bytes of HDCP CEK"
        //

        wrapped_length = 0;
        wrapped.reset(tz_wrap_hdcp_key(&tz, cursor, section, &wrapped_length));
        store_with_hash(self, DPP_HDCP_CEK, variant.cek_hash, wrapped.get(), wrapped_length);

        if (variant.write_hdcp_core) {
            static const unsigned char core = 0;
            dpp_write(self->channel, "\\MMO\\Hashes\\hdcpcor.bin", &core, sizeof(core),
                      DppWriteReplace);
        }

        cursor += section;
        remaining -= section;
    } catch (...) {
        memset(plain.get(), 0, length);
        throw;
    }

    memset(plain.get(), 0, length);
    dpp_write(self->channel, variant.ased, data, length, DppWriteReplace);
}

//
// Original 0xe140 (with 0xe20c): MirrorLink payload validated by the
// driver and stored without the ASED header.
//
static void ased_store_mirrorlink(Ased *self, const unsigned char *data, uint32_t length)
{
    const unsigned char *payload = data + ASED_HEADER_SIZE;
    const uint32_t payload_length = length - ASED_HEADER_SIZE;
    uint32_t request_size;
    std::unique_ptr<unsigned char[]> request = ased_request(payload, payload_length, &request_size);
    self->channel->vtable->execute(self->channel, AsedCommandValidateMirrorLink, request.get(),
                                   request_size, 0, 0);
    LogContext dpp("Dpp");
    dpp_write(self->channel, DPP_MIRRORLINK, payload, payload_length, DppWriteReplace);
}

//
// Original 0xdbc0: SSD key store.  The driver returns the key store
// (command 0x1e); the whole ASED is kept as devkeyas.bin, the key store is
// provisioned through BinaryPartitionDecrypt.dll, then the SSD partition
// hash and header are refreshed.
//
static void ased_store_ssd_key_store(Ased *self, const unsigned char *data, uint32_t length)
{
    const uint32_t payload_length = length - ASED_HEADER_SIZE;
    uint32_t request_size;
    std::unique_ptr<unsigned char[]> request =
        ased_request(data + ASED_HEADER_SIZE, payload_length, &request_size);
    std::unique_ptr<unsigned char[]> reply(new unsigned char[request_size]);
    self->channel->vtable->execute(self->channel, AsedCommandValidateSsd, request.get(), request_size,
                                   reply.get(), request_size);

    std::unique_ptr<unsigned char[]> key_store(new unsigned char[payload_length]);
    const uint32_t key_store_length = dword_at(reply.get());

    if (payload_length < key_store_length) {
        char message[100];
        sprintf_s(message, "Too small buffer for SSD payload.");
        throw Error(10001, message);
    }

    memcpy_s(key_store.get(), payload_length, reply.get() + 4, key_store_length);
    {
        LogContext dpp("Dpp");
        dpp_write(self->channel, DPP_SSD_KEYS_ASED, data, length, DppWriteReplace);
        Ssd ssd;
        ssd_provision_key_store(&ssd, key_store.get(), key_store_length);
        QcSsd partition(self->channel);
        uint32_t digest_size;
        std::unique_ptr<unsigned char[]> digest(ssd_hash_partition(&partition, &digest_size));
        ssd_store_hash(&partition, digest.get(), digest_size);
        ssd_send_header(&partition);
    }
}

//
// Original 0xd624: dispatch an ASED message by type and record the
// provisioned feature.
//
static void ased_dispatch(Ased *self, const unsigned char *data, uint32_t length)
{
    if (length < ASED_HEADER_SIZE) {
        throw Error(30002, "ASED too small.");
    }

    Channel *channel = self->channel;
    AsedFeatureBit feature;

    if (!memcmp(data, ASED_OVK, sizeof(AsedType))) {
        ased_store_ovk_certificate(self, data, length);
        feature = AsedFeatureOvk;
    } else if (!memcmp(data, ASED_OPM, sizeof(AsedType))) {
        ased_store_opm_keys(self, data, length);
        feature = AsedFeatureOpm;
    } else if (!memcmp(data, ASED_UEFI_CERTS, sizeof(AsedType))) {
        Uefi uefi(channel);
        uefi_process_ased(&uefi, data, length);
        feature = AsedFeatureUefiCerts;
    } else if (!memcmp(data, ASED_HDCP2, sizeof(AsedType))) {
        ased_store_hdcp2_keys(self, hdcp2_transmitter, data, length);
        feature = AsedFeatureHdcp2;
    } else if (!memcmp(data, ASED_HDCP2_RX, sizeof(AsedType))) {
        ased_store_hdcp2_keys(self, hdcp2_receiver, data, length);
        feature = AsedFeatureHdcp2Rx;
    } else if (!memcmp(data, ASED_MIRRORLINK, sizeof(AsedType))) {
        ased_store_mirrorlink(self, data, length);
        feature = AsedFeatureMirrorLink;
    } else if (!memcmp(data, ASED_SSD, sizeof(AsedType))) {
        ased_store_ssd_key_store(self, data, length);
        feature = AsedFeatureSsd;
    } else if (!memcmp(data, ASED_PVK, sizeof(AsedType))) {
        import_pvk(channel, data + ASED_HEADER_SIZE, length - ASED_HEADER_SIZE);
        feature = AsedFeaturePvk;
    } else if (!memcmp(data, ASED_DEVICE_CERTIFICATE, sizeof(AsedType))) {
        DevCert cert(channel);
        devcert_store_ased(&cert, data + ASED_HEADER_SIZE, length - ASED_HEADER_SIZE);
        feature = AsedFeatureDeviceCertificate;
    } else if (!memcmp(data, ASED_SUPERDONGLE, sizeof(AsedType))) {
        superdongle_store_ased(channel, data + ASED_HEADER_SIZE, length - ASED_HEADER_SIZE);
        feature = AsedFeatureSuperDongle;
    } else {
        throw Error(30002, "Unsupported ASED message.");
    }

    set_feature_bit(channel, feature);
}

//
// Original 0xd4e4: SIMLOCK messages carry separate lock data; every other
// type goes to the generic dispatcher.
//
static void ased_dispatch_with_lock_data(Ased *self, const unsigned char *data, uint32_t length,
                                         const void *lock_data, uint32_t lock_length)
{
    if (length < ASED_HEADER_SIZE) {
        throw Error(30002, "ASED too small.");
    }

    if (memcmp(data, ASED_SIMLOCK, sizeof(AsedType))) {
        ased_dispatch(self, data, length);
        return;
    }

    if (!lock_data) {
        throw Error(30002, "Missing lock data for ased SIMLOCK.");
    }

    simlock_store_ased(self->channel, data + ASED_HEADER_SIZE, length - ASED_HEADER_SIZE, lock_data,
                       lock_length);
    set_feature_bit(self->channel, AsedFeatureSimlock);
}

//
// Original 0xf380: both wrapped HDCP items must exist (size queries); with
// a non-zero flag the stored receiver ASED is imported again.
//
static void ased_check_hdcp_items(Ased *self, uint32_t reimport_receiver)
{
    LogContext dpp("Dpp");
    dpp_file_size(self->channel, DPP_HDCP_DATA);
    dpp_file_size(self->channel, DPP_HDCP_CEK);

    if (!reimport_receiver) {
        return;
    }

    const uint32_t size = dpp_file_size(self->channel, DPP_ASED_HDCP2_RX);
    std::unique_ptr<unsigned char[]> ased(new unsigned char[size]);
    dpp_read_file(self->channel, DPP_ASED_HDCP2_RX, 0, ased.get(), size);
    ased_dispatch(self, ased.get(), size);
}

//
// Original 0xd3dc: a stored SSD ASED whose length field does not match its
// size is wrapped in a fresh SSD header; anything else is copied as is.
// Takes ownership of data and returns a new[] buffer.
//
static unsigned char *normalize_ssd_ased(unsigned char *data, uint32_t *length)
{
    bool wrap = false;

    if (*length >= ASED_HEADER_SIZE && !memcmp(ASED_SSD, data, sizeof(AsedType)) &&
        dword_at(data + sizeof(AsedType)) != *length) {
        wrap = true;
    }

    unsigned char *result;

    if (!wrap) {
        result = new unsigned char[*length];
        memcpy_s(result, *length, data, *length);
    } else {
        const uint32_t wrapped_length = *length + ASED_HEADER_SIZE;
        result = new unsigned char[wrapped_length];
        memcpy_s(result, wrapped_length, ASED_SSD, sizeof(AsedType));
        memcpy_s(result + sizeof(AsedType), wrapped_length - sizeof(AsedType), &wrapped_length,
                 sizeof(wrapped_length));
        memcpy_s(result + ASED_HEADER_SIZE, wrapped_length - ASED_HEADER_SIZE, data, *length);
        *length = wrapped_length;
    }

    delete[] data;
    return result;
}

//
// Self checks of the provisioned ASED data (used by
// NPETSEC_ValidatePublicSecureData).
//

//
// Original 0xe918: integrity of one provisioned DPP item against its
// SHA-1 under \MMO\Hashes.  Each read runs under catch (...), which only
// logs ("Unable to read hash file '%s'" / "Unable to read data file
// '%s'") and leaves that item absent.  Neither present: not provisioned,
// valid unless required.  Only one present: partially provisioned,
// invalid.  Both: the digest size and bytes must match.
//

static uint32_t ased_validate_item_hash(Ased *self, const char *data_path, const char *hash_path,
                                        uint32_t required)
{
    std::unique_ptr<unsigned char[]> hash;
    std::unique_ptr<unsigned char[]> data;
    uint32_t hash_size = 0;
    uint32_t data_size = 0;
    bool hash_present = false;
    bool data_present = false;

    try {
        hash_size = dpp_file_size(self->channel, hash_path);
        hash.reset(new unsigned char[hash_size]);
        dpp_read_file(self->channel, hash_path, 0, hash.get(), hash_size);
        hash_present = true;
    } catch (...) {
    }

    try {
        data_size = dpp_file_size(self->channel, data_path);
        data.reset(new unsigned char[data_size]);
        dpp_read_file(self->channel, data_path, 0, data.get(), data_size);
        data_present = true;
    } catch (...) {
    }

    if (!hash_present && !data_present) {

        //
        // "It appears this data has not been provisioned..." (error level
        // when required, information otherwise).
        //

        return required ? 0 : 1;
    }

    if (!hash_present || !data_present) {

        //
        // "It appears this data is provisioned partially; self check
        // failure."
        //

        return 0;
    }

    uint32_t digest_size = 0;
    std::unique_ptr<unsigned char[]> digest(ased_sha1_digest(self, data.get(), data_size, &digest_size));

    if (hash_size != digest_size) {

        //
        // "Hash size mismatch for this data; self check failure."
        //

        return 0;
    }

    //
    // "Hash mismatch for this data; self check failure."
    //

    return memcmp(hash.get(), digest.get(), hash_size) ? 0 : 1;
}

//
// Original 0xe744: HDCP2 transmitter and receiver integrity.  The presence
// of each ASED is probed with a size query under catch (...); the
// transmitter and receiver both check the shared CEK/DATA provisioning
// items against their own hashes.  With every item absent and required
// set, at least one ASED must exist.
//

uint32_t ased_validate_hdcp2(Ased *self, uint32_t required)
{
    uint32_t transmitter = 1;
    uint32_t receiver = 1;

    try {
        dpp_file_size(self->channel, DPP_ASED_HDCP2);
    } catch (...) {
        transmitter = 0;
    }

    if (!ased_validate_item_hash(self, DPP_HDCP_CEK, "\\MMO\\Hashes\\HDCPCEK.bin", required) ||
        !ased_validate_item_hash(self, DPP_HDCP_DATA, "\\MMO\\Hashes\\HDCPDATA.bin", required)) {
        return 0;
    }

    try {
        dpp_file_size(self->channel, DPP_ASED_HDCP2_RX);
    } catch (...) {
        receiver = 0;
    }

    if (!ased_validate_item_hash(self, DPP_HDCP_CEK, "\\MMO\\Hashes\\HDCP2XRXCEK.bin", required) ||
        !ased_validate_item_hash(self, DPP_HDCP_DATA, "\\MMO\\Hashes\\HDCP2XRXDATA.bin", required)) {
        return 0;
    }

    if (!required || transmitter || receiver) {
        return 1;
    }

    //
    // "It appears HDCP2 has not been provisioned; self check failure."
    //

    return 0;
}

//
// Original 0xe654: OPM integrity, skipped (valid) unless secure boot is
// enabled in the SecFea efuse.
//

uint32_t ased_validate_opm(Ased *self, uint32_t required)
{
    if (!is_secure_boot_enabled(self->channel)) {

        //
        // "Secure boot not enabled, skipping OPM tests."
        //

        return 1;
    }

    if (!ased_validate_item_hash(self, "\\QCOM\\OPM_PRIV.PROVISION", "\\MMO\\Hashes\\OPM_PRIV.bin",
                                 required)) {
        return 0;
    }

    return ased_validate_item_hash(self, "\\QCOM\\OPM_PUB.PROVISION", "\\MMO\\Hashes\\OPM_PUB.bin", required);
}

//
// Original 0xe20c: driver validation (command 0x25) of a MirrorLink
// payload.
//

static void ased_verify_mirrorlink(Ased *self, const void *data, uint32_t length)
{
    uint32_t request_size;
    std::unique_ptr<unsigned char[]> request = ased_request(data, length, &request_size);

    self->channel->vtable->execute(self->channel, AsedCommandValidateMirrorLink, request.get(),
                                   request_size, 0, 0);
}

//
// Original 0xde48: with secure boot enabled, the stored MirrorLink data
// (\MMO\certs\mirlink.bin) must be readable and accepted by the driver.
// The read and the validation each run under catch (const Error &) and
// catch (...), which log and return 0 ("The MirrorLink ASED data appears
// to not be present", "... appears to invalid", or "Unknown failure
// occurred ...").
//

uint32_t ased_validate_mirrorlink(Ased *self)
{
    if (!is_secure_boot_enabled(self->channel)) {

        //
        // "Secure boot not enabled, skipping mirror link tests."
        //

        return 1;
    }

    std::unique_ptr<unsigned char[]> data;
    uint32_t length = 0;

    try {
        length = dpp_file_size(self->channel, DPP_MIRRORLINK);
        data.reset(new unsigned char[length]);
        dpp_read_file(self->channel, DPP_MIRRORLINK, 0, data.get(), length);
    } catch (...) {
        return 0;
    }

    try {
        ased_verify_mirrorlink(self, data.get(), length);
    } catch (...) {
        return 0;
    }

    return 1;
}

}

using namespace npetsec;

//
// NPETSEC_ImportMirlinkAsed (original 0x20a20): validate the MirrorLink
// payload with command 0x25 and store it as \MMO\certs\mirlink.bin.  A
// validation error is rethrown with its code as "Failed to validate
// mirrorlink ased data.".  No data pointer check (original).
//

extern "C" NPETSEC_STATUS NPETSEC_ImportMirlinkAsed(const void *data, uint32_t length)
{
    LogContext context("MirlinkAsed");
    return boundary([&]() {
        enter_export("NPETSEC_ImportMirlinkAsed");

        uint32_t request_size;
        std::unique_ptr<unsigned char[]> request = ased_request(data, length, &request_size);

        try {
            g_channel->vtable->execute(g_channel, AsedCommandValidateMirrorLink, request.get(),
                                       request_size, 0, 0);
        } catch (const Error &error) {
            throw Error(error.code, "Failed to validate mirrorlink ased data.");
        }

        LogContext dpp("Dpp");
        dpp_write(g_channel, DPP_MIRRORLINK, data, length, DppWriteReplace);
    });
}

//
// NPETSEC_ImportPVKAsed (original 0x20c40): raw PVK payload (no ASED
// header) through command 0x0f into the PVK DPP item.  No data pointer
// check (original).
//

extern "C" NPETSEC_STATUS NPETSEC_ImportPVKAsed(const void *data, uint32_t length)
{
    LogContext context("PvkAsed");
    return boundary([&]() {
        enter_export("NPETSEC_ImportPVKAsed");

        import_pvk(g_channel, data, length);
    });
}

//
// NPETSEC_ImportAsed (original 0x15e60): import an ASED message; SIMLOCK
// messages also need the lock data.
//

extern "C" NPETSEC_STATUS NPETSEC_ImportAsed(const void *data, uint32_t length, const void *lock_data,
                                             uint32_t lock_length)
{
    return boundary([&]() {
        enter_export("NPETSEC_ImportAsed");

        if (!data) {
            throw Error(30002, "data is null.");
        }

        Ased ased(g_channel);
        ased_dispatch_with_lock_data(&ased, static_cast<const unsigned char *>(data), length, lock_data, lock_length);
    });
}

//
// NPETSEC_ReImportHdcp2Ased (original 0x1d3b4): check the wrapped HDCP
// items and optionally import the stored receiver ASED again.
//

extern "C" NPETSEC_STATUS NPETSEC_ReImportHdcp2Ased(uint32_t reimport_receiver)
{
    return boundary([&]() {
        enter_export("NPETSEC_ReImportHdcp2Ased");

        Ased ased(g_channel);
        ased_check_hdcp_items(&ased, reimport_receiver);
    });
}

//
// NPETSEC_ReImportQcDeviceSwKeysAsed (original 0x20f5c): import the stored
// SSD key ASED again through NPETSEC_ImportAsed; its failure is rethrown
// with the last error code and text.
//

extern "C" NPETSEC_STATUS NPETSEC_ReImportQcDeviceSwKeysAsed()
{
    LogContext context("SsdAsed");
    return boundary([&]() {
        enter_export("NPETSEC_ReImportQcDeviceSwKeysAsed");

        LogContext dpp("Dpp");
        uint32_t length = dpp_file_size(g_channel, DPP_SSD_KEYS_ASED);
        unsigned char *stored = new unsigned char[length];
        dpp_read_file(g_channel, DPP_SSD_KEYS_ASED, 0, stored, length);
        std::unique_ptr<unsigned char[]> ased(normalize_ssd_ased(stored, &length));

        if (NPETSEC_ImportAsed(ased.get(), length, 0, 0) != 0) {
            throw Error(NPETSEC_LastError(), NPETSEC_LastErrorStr());
        }
    });
}
