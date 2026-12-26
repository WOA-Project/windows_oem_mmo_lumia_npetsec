//
// QcCdma: CDMA secrets (SPC, A-key, OTKSL) kept in modem NV and, encrypted by
// the security driver, in UEFI-backed permanent items.
//
// Original object 0x7a30/0x7b2c: {LogContext "QcCdma", borrowed channel}.
//
// A provisioned permanent item starts with the marker byte 0x69 followed by
// the encrypted blob produced by driver command 0x44.  Every write also sets
// the matching provisioning feature bit.
//

#include "qc_diag.h"
#include "production_flags.h"
#include <stdio.h>
#include <string.h>
#include <memory>
#include <vector>

namespace npetsec {

namespace {

#define CDMA_ITEM_MARKER 0x69
#define DRIVER_COMMAND_CRYPT 0x44

enum CryptOperation : uint32_t {
    CryptEncrypt = 0,
    CryptDecrypt = 1
};

enum CdmaNvItem : uint16_t {
    NvAKey = 0x19,                      // NV_A_KEY_I: {NAM, 8-byte A-key}
    NvSecCode = 0x55,                   // NV_SEC_CODE_I: six SPC digits
    NvOtksl = 0xdb                      // NV_OTKSL_I: six digits
};

enum CdmaPermanentItem : int32_t {
    PermanentSpc = 3,
    PermanentAKeyNam0 = 4,
    PermanentOtksl = 5,
    PermanentAKeyNam1 = 6
};

enum CdmaFeatureBit : uint32_t {
    FeatureSpc = 0x18,
    FeatureOtksl = 0x19,
    FeatureAKey = 0x1a
};

#define CDMA_CODE_DIGITS 6
#define CDMA_AKEY_SIZE 8
#define CDMA_NAM_LAST 1

struct QcCdma {
    LogContext log;
    Channel *channel;
    explicit QcCdma(Channel *transport) : log("QcCdma"), channel(transport) {}
};

typedef std::vector<std::unique_ptr<unsigned char[]>> Allocations;

unsigned char *own(Allocations &allocations, unsigned char *block)
{
    allocations.emplace_back(block);
    return block;
}

Error cdma_error(int32_t code, const char *format, uint32_t value)
{
    char message[160];
    sprintf_s(message, format, value);
    return Error(code, message);
}

//
// Original 0x28748: encrypt through the driver.  The request is
// {operation 0, padded length, padded length + 0x10, zero-padded data} in a
// buffer of padded length + 15 bytes (its last three bytes are never
// written); the reply is {DWORD size, data}.  Returns a new[] blob.
//
unsigned char *cdma_encrypt(QcCdma *cdma, const void *data, uint32_t size, uint32_t *result_size)
{
    Allocations allocations;
    const uint32_t padded = (size + 0xf) & ~0xfu;
    const uint32_t request_size = padded + 0x10 - 1;
    const uint32_t reply_size = padded + 0x18 - 1;
    unsigned char *request = own(allocations, new unsigned char[request_size]);
    unsigned char *reply = own(allocations, new unsigned char[reply_size]);

    //
    // "Encrypting data block (%d bytes)"
    //

    const uint32_t header[3] = {CryptEncrypt, padded, padded + 0x10};
    memcpy(request, header, sizeof(header));
    memset(request + sizeof(header), 0, padded);
    memcpy_s(request + sizeof(header), padded, data, size);
    cdma->channel->vtable->execute(cdma->channel, DRIVER_COMMAND_CRYPT, request, request_size,
                                   reply, reply_size);
    memcpy(result_size, reply, sizeof(*result_size));
    unsigned char *result = new unsigned char[*result_size];
    memcpy_s(result, *result_size, reply + 4, *result_size);
    return result;
}

//
// Original 0x285dc: decrypt through the driver.  The request is
// {operation 1, length, length - 0x10, data} (length + 15 bytes); the reply
// buffer holds length - 9 bytes.  Returns a new[] blob.
//
unsigned char *cdma_decrypt(QcCdma *cdma, const void *data, uint32_t size, uint32_t *result_size)
{
    Allocations allocations;
    const uint32_t request_size = size + 0xf;
    const uint32_t reply_size = size - 9;
    unsigned char *request = own(allocations, new unsigned char[request_size]);
    unsigned char *reply = own(allocations, new unsigned char[reply_size]);

    //
    // "Decrypting data block (%d bytes)"
    //

    const uint32_t header[3] = {CryptDecrypt, size, size - 0x10};
    memcpy(request, header, sizeof(header));
    memcpy_s(request + sizeof(header), size, data, size);
    cdma->channel->vtable->execute(cdma->channel, DRIVER_COMMAND_CRYPT, request, request_size,
                                   reply, reply_size);
    memcpy(result_size, reply, sizeof(*result_size));
    unsigned char *result = new unsigned char[*result_size];
    memcpy_s(result, *result_size, reply + 4, *result_size);
    return result;
}

//
// Store an encrypted blob behind the 0x69 marker in a permanent item.
//
void store_encrypted(QcCdma *cdma, Allocations &allocations, int32_t item,
                     const unsigned char *encrypted, uint32_t size, const char *too_small)
{
    unsigned char *blob = own(allocations, new unsigned char[size + 1]);
    blob[0] = CDMA_ITEM_MARKER;
    memcpy_s(blob + 1, size, encrypted, size);
    PermanentContext permanent(cdma->channel);
    const uint32_t capacity = permanent_item_size(item);

    if (capacity < size + 1) {
        throw cdma_error(10001, too_small, capacity);
    }

    write_permanent_item(permanent.channel, item, blob, size + 1);
}

//
// Read a permanent item; returns the decrypted blob, or null when the item
// does not carry the 0x69 marker (marker byte in *marker).
//
unsigned char *load_decrypted(QcCdma *cdma, PermanentContext &permanent, Allocations &allocations,
                              int32_t item, unsigned char *marker)
{
    //
    // "Getting ... from RPMB (%d bytes)"
    //

    uint32_t size = permanent_item_size(item);
    size = permanent_item_size(item);
    unsigned char *stored = own(allocations, new unsigned char[size]);
    read_permanent_item(permanent.channel, item, stored, &size);
    size -= 1;
    *marker = stored[0];

    if (stored[0] != CDMA_ITEM_MARKER) {
        return 0;
    }

    uint32_t plain_size = 0;
    return own(allocations, cdma_decrypt(cdma, stored + 1, size, &plain_size));
}

//
// Original 0x28a88 (OTKSL, NV 0xdb, item 5, bit 0x19) and 0x29298 (SPC,
// NV 0x55, item 3, bit 0x18): six digits to NV and, encrypted, to RPMB.
//
void store_code(QcCdma *cdma, const void *code, uint16_t nv_item, int32_t item, uint32_t bit,
                const char *too_small)
{
    Allocations allocations;
    uint32_t size = 0;
    unsigned char *encrypted = own(allocations, cdma_encrypt(cdma, code, CDMA_CODE_DIGITS, &size));

    //
    // "Writing ... to modem NV (%d bytes)"
    //

    Qc qc(cdma->channel);
    qc_write_nv_item(&qc, nv_item, 0, code, CDMA_CODE_DIGITS);

    //
    // "Storing ... to RPMB (%d bytes)"
    //

    store_encrypted(cdma, allocations, item, encrypted, size, too_small);
    set_feature_bit(cdma->channel, bit);
}

//
// Original 0x28a88.
//
void cdma_store_otksl(QcCdma *cdma, const void *code)
{
    store_code(cdma, code, NvOtksl, PermanentOtksl, FeatureOtksl,
               "RPMB storage location too small for encrypted OTKSL.");
}

//
// Original 0x29298.
//
void cdma_store_spc(QcCdma *cdma, const void *code)
{
    store_code(cdma, code, NvSecCode, PermanentSpc, FeatureSpc,
               "RPMB storage location too small for encrypted SPC.");
}

//
// Original 0x28930: the OTKSL from RPMB as a NUL-terminated six-digit string.
// Six bytes are copied whatever the decrypted size.
//
void cdma_read_otksl(QcCdma *cdma, char *code)
{
    PermanentContext permanent(cdma->channel);
    Allocations allocations;
    unsigned char marker;
    const unsigned char *plain = load_decrypted(cdma, permanent, allocations, PermanentOtksl,
                                                &marker);

    if (!plain) {
        throw cdma_error(30003, "The OTKSL has not been provisioned to the device.", marker);
    }

    memcpy_s(code, CDMA_CODE_DIGITS + 1, plain, CDMA_CODE_DIGITS);
    code[CDMA_CODE_DIGITS] = 0;
}

//
// Original 0x29130: the SPC from RPMB, or "000000" when not provisioned.
//
void cdma_read_spc(QcCdma *cdma, char *code)
{
    PermanentContext permanent(cdma->channel);
    Allocations allocations;
    unsigned char marker;
    const unsigned char *plain = load_decrypted(cdma, permanent, allocations, PermanentSpc,
                                                &marker);

    if (!plain) {

        //
        // "The SPC code has not been provisioned to the device, assuming default."
        //

        strcpy_s(code, CDMA_CODE_DIGITS + 1, "000000");
        return;
    }

    memcpy_s(code, CDMA_CODE_DIGITS + 1, plain, CDMA_CODE_DIGITS);
    code[CDMA_CODE_DIGITS] = 0;
}

//
// Original 0x28de8: A-key for NAM 0/1 to NV item 0x19 ({NAM, key}) and,
// encrypted, to permanent item 4 (NAM 0) or 6 (NAM 1); feature bit 0x1a.
//
void cdma_store_akey(QcCdma *cdma, uint8_t nam, const void *akey)
{
    Allocations allocations;

    if (nam > CDMA_NAM_LAST) {
        throw cdma_error(30002, "Invalid NAM specified (%d)", nam);
    }

    uint32_t size = 0;
    unsigned char *encrypted = own(allocations, cdma_encrypt(cdma, akey, CDMA_AKEY_SIZE, &size));
    unsigned char value[CDMA_AKEY_SIZE + 1];
    value[0] = nam;
    memcpy_s(value + 1, CDMA_AKEY_SIZE, akey, CDMA_AKEY_SIZE);

    //
    // "Writing a-key to modem NV (%d bytes)"
    //

    Qc qc(cdma->channel);
    qc_write_nv_item(&qc, NvAKey, 0, value, sizeof(value));

    //
    // "Storing a-key to RPMB Nam %d (%d bytes)"
    //

    store_encrypted(cdma, allocations, nam == 1 ? PermanentAKeyNam1 : PermanentAKeyNam0,
                    encrypted, size, "RPMB storage location too small for encrypted a-key.");
    set_feature_bit(cdma->channel, FeatureAKey);
}

//
// Original 0x28c54: the eight-byte A-key of NAM 0/1 from RPMB.
//
void cdma_read_akey(QcCdma *cdma, uint8_t nam, void *akey)
{
    PermanentContext permanent(cdma->channel);
    Allocations allocations;

    if (nam > CDMA_NAM_LAST) {
        throw cdma_error(30002, "Invalid NAM specified (%d)", nam);
    }

    unsigned char marker;
    const unsigned char *plain = load_decrypted(
        cdma, permanent, allocations, nam == 1 ? PermanentAKeyNam1 : PermanentAKeyNam0, &marker);

    if (!plain) {
        throw cdma_error(30003, "The a-key has not been provisioned to the device.", marker);
    }

    memcpy_s(akey, CDMA_AKEY_SIZE, plain, CDMA_AKEY_SIZE);
}

//
// Original 0x2901c: unlock the modem SPC with the given six digits, or with
// the provisioned SPC (default "000000") when none is given.
//
void cdma_unlock_spc(QcCdma *cdma, const char *code)
{
    char digits[CDMA_CODE_DIGITS + 1];
    memset(digits, 0xcc, sizeof(digits));

    if (code) {
        memcpy_s(digits, sizeof(digits), code, CDMA_CODE_DIGITS);
        digits[CDMA_CODE_DIGITS] = 0;
    } else {
        cdma_read_spc(cdma, digits);
    }

    Qc qc(cdma->channel);

    if (strlen(digits) != CDMA_CODE_DIGITS) {
        throw cdma_error(30002, "SPC code length mismatch. Need %d digits.", CDMA_CODE_DIGITS);
    }

    qc_spc_unlock(&qc, digits);
}

}

}

using namespace npetsec;

//
// Original 0x1aed8.
//
extern "C" NPETSEC_STATUS NPETSEC_QcNvSetOtksl(const void *code)
{
    return boundary([&]() {
        enter_export("NPETSEC_QcNvSetOtksl");

        if (!code) {
            throw Error(30002, "code is null.");
        }

        QcCdma cdma(g_channel);
        cdma_store_otksl(&cdma, code);
    });
}

//
// Original 0x1afd8.
//
extern "C" NPETSEC_STATUS NPETSEC_QcNvGetOtkslExternal(char *code)
{
    return boundary([&]() {
        enter_export("NPETSEC_QcNvGetOtkslExternal");

        QcCdma cdma(g_channel);
        cdma_read_otksl(&cdma, code);
    });
}

//
// Original 0x1b0b4.
//
extern "C" NPETSEC_STATUS NPETSEC_QcNvSetAkey(uint8_t nam, const void *akey)
{
    return boundary([&]() {
        enter_export("NPETSEC_QcNvSetAkey");

        if (!akey) {
            throw Error(30002, "code is null.");
        }

        QcCdma cdma(g_channel);
        cdma_store_akey(&cdma, nam, akey);
    });
}

//
// Original 0x1b1b8.
//
extern "C" NPETSEC_STATUS NPETSEC_QcNvGetAkeyExternal(uint8_t nam, void *akey)
{
    return boundary([&]() {
        enter_export("NPETSEC_QcNvGetAkeyExternal");

        QcCdma cdma(g_channel);
        cdma_read_akey(&cdma, nam, akey);
    });
}

//
// Original 0x1b298.
//
extern "C" NPETSEC_STATUS NPETSEC_QcNvSetSpCode(const void *code)
{
    return boundary([&]() {
        enter_export("NPETSEC_QcNvSetSpCode");

        if (!code) {
            throw Error(30002, "code is null.");
        }

        QcCdma cdma(g_channel);
        cdma_store_spc(&cdma, code);
    });
}

//
// GetSpCode and GetSpCodeExternal share one body; only their authorization
// entries differ.
//

//
// Original 0x1b398.
//
extern "C" NPETSEC_STATUS NPETSEC_QcNvGetSpCodeExternal(char *code)
{
    return boundary([&]() {
        enter_export("NPETSEC_QcNvGetSpCodeExternal");

        QcCdma cdma(g_channel);
        cdma_read_spc(&cdma, code);
    });
}

//
// Original 0x1b474.
//
extern "C" NPETSEC_STATUS NPETSEC_QcNvGetSpCode(char *code)
{
    return boundary([&]() {
        enter_export("NPETSEC_QcNvGetSpCode");

        QcCdma cdma(g_channel);
        cdma_read_spc(&cdma, code);
    });
}

//
// Original 0x1b550.
//
extern "C" NPETSEC_STATUS NPETSEC_QcNvSpcUnlock(const char *code)
{
    return boundary([&]() {
        enter_export("NPETSEC_QcNvSpcUnlock");

        QcCdma cdma(g_channel);
        cdma_unlock_spc(&cdma, code);
    });
}

//
// CDMA preferred roaming list over DIAG_PR_LIST_WR_F (0x48).
//
// Original object 0xad44/0xad88: {QcDiagCommand, LogContext "QcDiagPrl"}.
//

namespace npetsec {

namespace {

#define DIAG_PR_LIST_WR_F   0x48
#define DIAG_BAD_SPC_MODE_F 0x42
#define PRL_CHUNK_SIZE      0x78
#define PRL_REQUEST_SIZE    (6 + PRL_CHUNK_SIZE)

struct QcDiagPrl {
    QcDiagCommand command;
    LogContext log;
    QcDiagPrl() : log("QcDiagPrl") {}
};

//
// Original 0x41948: one PR list chunk {0x48, sequence, more, NAM, USHORT
// length in bits, 0x78 data bytes zero padded}.  The modem answers 0x48;
// 0x42 means the SPC is locked.
//
void prl_send_chunk(QcDiagPrl *prl, uint8_t nam, const unsigned char *data, uint32_t size,
                    uint8_t sequence, uint32_t more)
{
    char message[100];

    if (size > PRL_CHUNK_SIZE) {
        sprintf_s(message, "Too large PRL chunk size (%d bytes.)", size);
        throw Error(10001, message);
    }

    unsigned char request[PRL_REQUEST_SIZE];
    unsigned char reply[QC_DIAG_MAX_RX_MESSAGE_SIZE];
    const uint16_t bits = static_cast<uint16_t>(size * 8);

    memset(reply, 0xcc, sizeof(reply));
    request[0] = DIAG_PR_LIST_WR_F;
    request[1] = sequence;
    request[2] = more ? 1 : 0;
    request[3] = nam;
    memcpy(request + 4, &bits, sizeof(bits));
    memcpy_s(request + 6, PRL_CHUNK_SIZE, data, size);

    if (size < PRL_CHUNK_SIZE) {
        memset(request + 6 + size, 0, PRL_CHUNK_SIZE - size);
    }

    //
    // "Writing chunk #%d of PR list data (%d bytes)%s"
    //

    diag_command_run(&prl->command, request, sizeof(request), reply);

    if (reply[0] == DIAG_BAD_SPC_MODE_F) {
        sprintf_s(message, "PR list write error - SPC is locked; response %d.", reply[0]);
        throw Error(50002, message);
    }

    if (reply[0] != DIAG_PR_LIST_WR_F) {
        sprintf_s(message, "PR list write error; response %d.", reply[0]);
        throw Error(50001, message);
    }
}

//
// Original 0x41b7c (through 0x288c0): the list is sent in 0x78-byte
// chunks numbered from 0; every chunk but the last has "more" set.  An
// empty list sends nothing.
//
void prl_write(QcDiagPrl *prl, uint8_t nam, const unsigned char *data, uint32_t size)
{
    uint8_t sequence = 0;

    for (uint32_t remaining = size; remaining != 0; ++sequence) {
        const uint32_t chunk = remaining > PRL_CHUNK_SIZE ? PRL_CHUNK_SIZE : remaining;

        remaining -= chunk;
        prl_send_chunk(prl, nam, data, chunk, sequence, remaining != 0);
        data += chunk;
    }
}

}

}

//
// NPETSEC_WriteCdmaPrList (original 0x1591c).  The NAM is not validated.
//

extern "C" NPETSEC_STATUS NPETSEC_WriteCdmaPrList(uint8_t nam, const void *data, uint32_t size)
{
    return boundary([&]() {
        enter_export("NPETSEC_WriteCdmaPrList");

        if (!data) {
            throw Error(30002, "data is null.");
        }

        QcCdma cdma(g_channel);
        QcDiagPrl prl;
        prl_write(&prl, nam, static_cast<const unsigned char *>(data), size);
    });
}
