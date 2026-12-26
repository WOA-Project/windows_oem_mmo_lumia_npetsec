//
// NPC (network personalization certificate) identity values.
//
// The NPC carries the device's ESN entries (BT_ID, WLAN_ID..WLAN4ID, GSM,
// GSM2, MEID), each an 8-byte name and a 32-byte value.  Burned devices
// read them from the security driver; unburned ones parse the provisioned
// certificate file directly.  Every identity export first cross-checks the
// NPC against the Qualcomm provisioning (BT/WLAN provision files in the DPP
// and the IMEI/MEID NV items); that check only logs mismatches.
//
// Original object 0x6ec0/0x6f14: {vtable 0x100723d8, LogContext "Npc",
// borrowed channel, owner flag (0 here), extra word (0 here)}.
//

#include "lifecycle_internal.h"
#include "driver_api.h"
#include "qc_diag.h"
#include "dpp_internal.h"
#include "production_flags.h"
#include <memory>
#include <stdio.h>
#include <string.h>

namespace npetsec {

#define NPC_CERTIFICATE_PATH "C:\\DPP\\MMO\\CERTS\\NPC"
#define NPC_MAGIC "NPC0"
#define NPC_ENTRY_COUNT_OFFSET 0x94
#define NPC_ENTRIES_OFFSET 0x98
#define NPC_ENTRY_SIZE 0x28
#define NPC_ENTRY_VALUE_OFFSET 8
#define NPC_SIGNED_TRAILER 0x198
#define NPC_UNSIGNED_TRAILER 0x118
#define NPC_VALUE_SIZE 0x20
#define NPC_NAME_SIZE 8

#define DPP_BT_PROVISION "\\QCOM\\BT.Provision"
#define DPP_WLAN_PROVISION "\\QCOM\\WLAN.Provision"
#define DPP_NPC_CERTIFICATE "\\MMO\\certs\\npc"
#define NPC_PROVISIONED_FEATURE_BIT 2
#define BT_PROVISION_SIZE 8
#define WLAN_PROVISION_SIZE 0x1b
#define WLAN_ADDRESS_COUNT 4
#define MAC_ADDRESS_SIZE 6

enum NpcCommand : uint32_t {
    NpcCommandImported = 0x10,
    NpcCommandReadEsn = 0x11
};

struct Npc {
    LogContext log;
    Channel *channel;
    uint32_t owner;
    uint32_t extra;
    Npc(Channel *transport, uint32_t value) : log("Npc"), channel(transport), owner(0), extra(value) {}
};

static Error npc_error(int32_t code, const char *format, uint32_t value)
{
    char message[160];
    sprintf_s(message, format, value);
    return Error(code, message);
}

//
// Original 0x15208: ESN value through the driver (command 0x11 with the
// zero-padded 8-byte name; 32-byte reply, checked-image fill 0xCC).
//
static void npc_read_esn(Npc *self, const char *name, void *value)
{
    char request[NPC_NAME_SIZE];
    unsigned char reply[NPC_VALUE_SIZE];
    memset(request, 0, sizeof(request));
    memset(reply, 0xcc, sizeof(reply));

    strncpy_s(request, NPC_NAME_SIZE, name, NPC_NAME_SIZE);
    self->channel->vtable->execute(self->channel, NpcCommandReadEsn, request, sizeof(request), reply,
                                   sizeof(reply));
    memcpy_s(value, NPC_VALUE_SIZE, reply, NPC_VALUE_SIZE);
}

//
// Original 0x14ed8: ESN value from the provisioned certificate file.  The
// name is matched as a prefix (strlen(name) bytes), so "GSM" also matches a
// "GSM2" entry listed first.  The file size must equal the entry table plus
// either the signed (0x198) or unsigned (0x118) trailer.
//
static void npc_read_file_value(Npc *self, const char *name, void *value)
{
    ConfigContext context(self->channel);

    HANDLE file = driver_api.create_file(NPC_CERTIFICATE_PATH, GENERIC_READ, 0, 0, OPEN_EXISTING,
                                         FILE_ATTRIBUTE_NORMAL, 0);

    if (file == INVALID_HANDLE_VALUE) {
        throw Error(20002, "Cannot open NPC certificate file.");
    }

    const DWORD size = driver_api.file_size(file, 0);
    std::unique_ptr<unsigned char[]> data(new unsigned char[size]);
    DWORD transferred = 0xcccccccc;
    driver_api.read_file(file, data.get(), size, &transferred, 0);
    driver_api.close(file);

    if (transferred != size) {
        throw Error(20002, "Cannot read NPC certificate file.");
    }

    if (size < 4) {
        throw Error(40001, "NPC Certificate too short.");
    }

    if (memcmp(data.get(), NPC_MAGIC, 4) != 0) {
        throw Error(40001, "Not a legal NPC certificate.");
    }

    if (size < NPC_ENTRIES_OFFSET) {
        throw Error(40001, "NPC body too short.");
    }

    uint32_t count;
    memcpy(&count, data.get() + NPC_ENTRY_COUNT_OFFSET, sizeof(count));

    if (size != count * NPC_ENTRY_SIZE + NPC_SIGNED_TRAILER &&
        size != count * NPC_ENTRY_SIZE + NPC_UNSIGNED_TRAILER) {
        throw Error(40001, "NPC size mismatch!");
    }

    if (count == 0) {
        throw Error(40002, "Unable to get ESN");
    }

    for (uint32_t index = 0;; ++index) {
        if (index >= count) {
            throw Error(40002, "Unable to get ESN");
        }

        const unsigned char *entry = data.get() + NPC_ENTRIES_OFFSET + index * NPC_ENTRY_SIZE;

        if (memcmp(entry, name, strlen(name)) == 0) {
            memcpy_s(value, NPC_VALUE_SIZE, entry + NPC_ENTRY_VALUE_OFFSET, NPC_VALUE_SIZE);
            return;
        }
    }
}

//
// Original 0x14e4c: driver read when the device reports burned (command
// 0x0d, see is_production_done), certificate file otherwise.
//
static void npc_read_value(Npc *self, const char *name, void *value)
{
    LogContext mode("Mode");

    if (is_production_done(self->channel)) {
        npc_read_esn(self, name, value);
    } else {
        npc_read_file_value(self, name, value);
    }
}

//
// Original 0x27e98: reverse a 6-byte MAC address in place.
//
static void reverse_mac_address(Npc *, unsigned char *address)
{
    for (int index = 0; index < 3; ++index) {
        const unsigned char swap = address[index];
        address[index] = address[5 - index];
        address[5 - index] = swap;
    }
}

//
// Original 0x27ca8: BT.Provision (DPP item 1) must be 8 bytes whose last
// six are the NPC BT address.
//
static void npc_check_bt_provision(Npc *self, const unsigned char *address)
{
    LogContext dpp("Dpp");
    const uint32_t size = dpp_file_size(self->channel, DPP_BT_PROVISION);

    if (size != BT_PROVISION_SIZE) {
        throw Error(20008, "Invalid size of QC BT.PROVISION file");
    }

    unsigned char provision[BT_PROVISION_SIZE];
    memset(provision, 0xcc, sizeof(provision));
    dpp_read_file(self->channel, DPP_BT_PROVISION, 0, provision, size);

    if (memcmp(provision + 2, address, MAC_ADDRESS_SIZE) != 0) {
        throw Error(20008, "Invalid MAC address in QC BT.PROVISION file");
    }
}

//
// Original 0x27a20: WLAN.Provision (DPP item 2) must be 27 bytes: byte 2 is
// the address count, then four 6-byte addresses.  All four are compared
// whatever the count (the message says BT.PROVISION, as in the original).
//
static void npc_check_wlan_provision(Npc *self, uint32_t count, const unsigned char (*addresses)[NPC_VALUE_SIZE])
{
    LogContext dpp("Dpp");
    const uint32_t size = dpp_file_size(self->channel, DPP_WLAN_PROVISION);

    if (size != WLAN_PROVISION_SIZE) {
        throw Error(20008, "Invalid size of QC WLAN.PROVISION file");
    }

    unsigned char provision[WLAN_PROVISION_SIZE + 1];
    memset(provision, 0xcc, sizeof(provision));
    dpp_read_file(self->channel, DPP_WLAN_PROVISION, 0, provision, size);

    if (provision[2] != count) {
        throw Error(20008, "Invalid number of addresses in QC WLAN.PROVISION file");
    }

    for (uint32_t index = 0; index < WLAN_ADDRESS_COUNT; ++index) {
        if (memcmp(provision + 3 + index * MAC_ADDRESS_SIZE, addresses[index], MAC_ADDRESS_SIZE) != 0) {
            throw npc_error(20008, "Invalid MAC address (#%d) in QC BT.PROVISION file", index + 1);
        }
    }
}

//
// Original 0x27f30: cross-check the NPC identities against the Qualcomm
// provisioning.  Every step runs under catch (const Error &), which only
// logs ("Failed to validate BT_ID: %d", ...) and clears the result; WLAN
// values that cannot be read are zeroed before the comparison.  A missing
// GSM2 or MEID entry skips that comparison without failing.  The callers
// ignore the result, so mismatches never fail an identity read.
//
static bool npc_validate_identities(Npc *self)
{
    bool valid = true;
    unsigned char values[WLAN_ADDRESS_COUNT][NPC_VALUE_SIZE];
    memset(values, 0xcc, sizeof(values));

    // "Checking NPC identifiers provisioned to QC"
    try {
        npc_read_esn(self, "BT_ID", values[0]);
        reverse_mac_address(self, values[0]);
        npc_check_bt_provision(self, values[0]);
    } catch (const Error &) {
        valid = false;
    }

    static const char *const wlan_names[WLAN_ADDRESS_COUNT] = {"WLAN_ID", "WLAN2ID", "WLAN3ID", "WLAN4ID"};

    for (uint32_t index = 0; index < WLAN_ADDRESS_COUNT; ++index) {
        try {
            npc_read_esn(self, wlan_names[index], values[index]);
            reverse_mac_address(self, values[index]);
        } catch (const Error &) {
            memset(values[index], 0, MAC_ADDRESS_SIZE);
            valid = false;
        }
    }

    try {
        npc_check_wlan_provision(self, WLAN_ADDRESS_COUNT, values);
    } catch (const Error &) {
        valid = false;
    }

    try {
        npc_read_esn(self, "GSM", values[0]);
        QcDiagImei imei;
        imei_read(&imei, 0);

        if (!imei_matches(&imei, values[0])) {
            throw Error(20008, "QC IMEI does not match NPC");
        }
    } catch (const Error &) {
        valid = false;
    }

    bool present = true;

    try {
        npc_read_esn(self, "GSM2", values[0]);
    } catch (...) {
        // "NPC has no GSM2, no need to validate."
        present = false;
    }

    if (present) {
        try {
            QcDiagImei imei;
            imei_read(&imei, 1);

            if (!imei_matches(&imei, values[0])) {
                throw Error(20008, "QC IMEI2 does not match NPC");
            }
        } catch (const Error &) {
            valid = false;
        }
    }

    present = true;

    try {
        npc_read_esn(self, "MEID", values[0]);
    } catch (...) {
        // "NPC has no meid, no need to validate."
        present = false;
    }

    if (present) {
        try {
            QcDiagMeid meid;
            meid_read(&meid);

            if (!meid_matches(&meid, values[0])) {
                throw Error(20008, "QC MEID does not match NPC");
            }
        } catch (const Error &) {
            valid = false;
        }
    }

    return valid;
}

//
// Original 0x27ddc: write BT.Provision as {1, 6, address}.
//
static void npc_write_bt_provision(Npc *self, const unsigned char *address)
{
    unsigned char provision[BT_PROVISION_SIZE];
    provision[0] = 1;
    provision[1] = MAC_ADDRESS_SIZE;
    memcpy_s(provision + 2, MAC_ADDRESS_SIZE, address, MAC_ADDRESS_SIZE);

    LogContext dpp("Dpp");
    dpp_write(self->channel, DPP_BT_PROVISION, provision, sizeof(provision), DppWriteReplace);
}

//
// Original 0x27bbc: write WLAN.Provision as {1, 0x19, 4, count addresses};
// bytes past the copied addresses keep the checked-image 0xCC fill.
//
static void npc_write_wlan_provision(Npc *self, uint32_t count, const unsigned char (*addresses)[NPC_VALUE_SIZE])
{
    unsigned char provision[WLAN_PROVISION_SIZE];
    memset(provision, 0xcc, sizeof(provision));
    provision[0] = 1;
    provision[1] = 0x19;
    provision[2] = WLAN_ADDRESS_COUNT;

    for (uint32_t index = 0; index < count; ++index) {
        memcpy_s(provision + 3 + index * MAC_ADDRESS_SIZE, MAC_ADDRESS_SIZE, addresses[index], MAC_ADDRESS_SIZE);
    }

    LogContext dpp("Dpp");
    dpp_write(self->channel, DPP_WLAN_PROVISION, provision, sizeof(provision), DppWriteReplace);
}

//
// Original 0x278dc: provision one IMEI NV context and read it back.  A
// failed write is only logged ("Warning, writing IMEI #%d resulted in
// error, will check..."); a failed read-back is 20001 and a different
// read-back value 50005.
//
static void npc_provision_imei(Npc *, uint16_t context, const unsigned char *value)
{
    QcDiagImei imei;
    imei_set_value(&imei, value);

    try {
        imei_write(&imei, context);
    } catch (...) {
    }

    try {
        imei_read(&imei, context);
    } catch (...) {
        throw npc_error(20001, "Unable to read provisioned IMEI #%d from modem.", context);
    }

    if (!imei_matches(&imei, value)) {
        throw npc_error(50005, "Unable to re-provision IMEI #%d (it appears it is being rewritten to "
                        "different value.)", context);
    }
}

//
// Original 0x27408: provision the NPC identities to the Qualcomm side.
//
// BT and each WLAN read run under catch (const Error &) that logs and clears
// the result (unreadable WLAN values are zeroed); the WLAN.Provision write
// itself is not caught.  A missing GSM entry is fatal and rethrown as
// "Unable to get GSM ID (IMEI) from NPC: <message>" with its code.  IMEI
// context 0 gets GSM; with a GSM2 entry, context 2 gets GSM and context 1
// GSM2 (original order).  A missing MEID only skips the MEID step.  Any
// cleared result ends in 20001.
//
static void npc_provision(Npc *self)
{
    bool valid = true;
    unsigned char values[WLAN_ADDRESS_COUNT][NPC_VALUE_SIZE];
    memset(values, 0xcc, sizeof(values));

    try {
        npc_read_esn(self, "BT_ID", values[0]);
        reverse_mac_address(self, values[0]);
        npc_write_bt_provision(self, values[0]);
    } catch (const Error &) {
        valid = false;
    }

    static const char *const wlan_names[WLAN_ADDRESS_COUNT] = {"WLAN_ID", "WLAN2ID", "WLAN3ID", "WLAN4ID"};

    for (uint32_t index = 0; index < WLAN_ADDRESS_COUNT; ++index) {
        try {
            npc_read_esn(self, wlan_names[index], values[index]);
            reverse_mac_address(self, values[index]);
        } catch (const Error &) {
            memset(values[index], 0, MAC_ADDRESS_SIZE);
            valid = false;
        }
    }

    npc_write_wlan_provision(self, WLAN_ADDRESS_COUNT, values);

    try {
        npc_read_esn(self, "GSM", values[0]);
    } catch (const Error &error) {
        char message[400];
        sprintf_s(message, "Unable to get GSM ID (IMEI) from NPC: %s", error.message.c_str());
        throw Error(error.code, message);
    }

    npc_provision_imei(self, 0, values[0]);

    bool present = true;

    try {
        npc_read_esn(self, "GSM2", values[1]);
    } catch (const Error &) {
        // "No secondary IMEI in NPC; assuming single SIM device"
        present = false;
    }

    if (present) {
        npc_provision_imei(self, 2, values[0]);
        npc_provision_imei(self, 1, values[1]);
    }

    present = true;

    try {
        npc_read_esn(self, "MEID", values[0]);
    } catch (const Error &) {
        // "Unable to get MEID ID from NPC: %d"
        present = false;
    }

    if (present) {
        QcDiagMeid meid;
        memcpy_s(meid.meid, sizeof(meid.meid), values[0], sizeof(meid.meid));

        try {
            meid_write(&meid);
        } catch (...) {
            // "Warning, writing MEID resulted in error, will check..."
        }

        try {
            meid_read(&meid);
        } catch (...) {
            throw Error(20001, "Unable to read provisioned MEID from modem.");
        }

        if (!meid_matches(&meid, values[0])) {
            throw Error(50005, "Unable to re-provision MEID (it appears it is being rewritten to "
                        "different value.)");
        }
    }

    if (!valid) {
        throw Error(20001, "Unable to provision all identifiers.");
    }
}

//
// Original 0x14b98/0x14d34: read the current NPC item whole (so an NPC must
// already exist), replace it, then signal the driver with command 0x10.
//
static void npc_replace(Npc *self, const void *certificate, uint32_t length)
{
    {
        LogContext dpp("Dpp");
        const uint32_t size = dpp_file_size(self->channel, DPP_NPC_CERTIFICATE);
        std::unique_ptr<unsigned char[]> current(new unsigned char[size]);
        dpp_read_file(self->channel, DPP_NPC_CERTIFICATE, 0, current.get(), size);
    }

    LogContext dpp("Dpp");
    dpp_write(self->channel, DPP_NPC_CERTIFICATE, certificate, length, DppWriteReplace);
    self->channel->vtable->execute(self->channel, NpcCommandImported, 0, 0, 0, 0);
}

//
// Original 0x28424: import, then provision unless the object's extra word
// is set (the Qc variant).
//
static void npc_import_and_provision(Npc *self, const void *certificate, uint32_t length)
{
    npc_replace(self, certificate, length);

    if (self->extra == 0) {
        npc_provision(self);
    }
}

//
// Original 0x1ccfc: NPC entry name of an IMEI index.
//
static const char *npc_imei_entry_name(uint32_t index)
{
    if (index == 0) {
        return "GSM";
    }

    if (index != 1) {
        throw Error(30002, "Unsupported IMEI index specified.");
    }

    return "GSM2";
}

//
// Validated NPC value (the common body of the identity exports).
//
static void read_identity(const char *name, unsigned char (&value)[NPC_VALUE_SIZE])
{
    Npc npc(g_channel, 0);
    npc_validate_identities(&npc);
    npc_read_value(&npc, name, value);
}

//
// Body of the self-test NPC check (original 0x2bfbc without its catch):
// the cross-check with an NPC object built with extra word 1, as in
// NPETSEC_QcValidateNpCertificate.
//
uint32_t validate_npc_identifiers(Channel *channel)
{
    Npc npc(channel, 1);
    return npc_validate_identities(&npc) ? 1 : 0;
}

}

using namespace npetsec;

//
// NPETSEC_ReadImeiRawEx (original 0x1cbe8): 8 raw IMEI bytes of SIM slot
// index (0 = GSM, 1 = GSM2).  The index is only checked after the NPC
// cross-check.  No output pointer check.
//

extern "C" NPETSEC_STATUS NPETSEC_ReadImeiRawEx(uint32_t index, uint8_t *imei)
{
    return boundary([&]() {
        enter_export("NPETSEC_ReadImeiRawEx");

        Npc npc(g_channel, 0);
        npc_validate_identities(&npc);
        const char *name = npc_imei_entry_name(index);
        unsigned char value[NPC_VALUE_SIZE];
        memset(value, 0xcc, sizeof(value));
        npc_read_value(&npc, name, value);
        memcpy_s(imei, 8, value, 8);
    });
}

//
// NPETSEC_ReadImeiRaw (original 0x1cd98): tail call to ReadImeiRawEx(0).
//

extern "C" NPETSEC_STATUS NPETSEC_ReadImeiRaw(uint8_t *imei)
{
    return NPETSEC_ReadImeiRawEx(0, imei);
}

//
// NPETSEC_ReadImeiStrEx (original 0x1ca7c): 15 decimal digits.  The first
// byte only contributes its high nibble; later bytes low then high nibble.
// A failed raw read is rethrown with its recorded status and message.
//

extern "C" NPETSEC_STATUS NPETSEC_ReadImeiStrEx(uint32_t index, char *text)
{
    return boundary([&]() {
        enter_export("NPETSEC_ReadImeiStrEx");

        unsigned char raw[12];
        memset(raw, 0xcc, sizeof(raw));

        if (NPETSEC_ReadImeiRawEx(index, raw) != 0) {
            throw Error(g_last_error_code, g_last_error_message);
        }

        int length = 0;

        for (int index_byte = 0; index_byte < 8; ++index_byte) {
            if (index_byte > 0) {
                text[length++] = static_cast<char>((raw[index_byte] & 0xf) + '0');
            }

            text[length++] = static_cast<char>((raw[index_byte] >> 4) + '0');
        }

        text[length] = 0;
    });
}

//
// NPETSEC_ReadImeiStr (original 0x1cd68): tail call to ReadImeiStrEx(0).
//

extern "C" NPETSEC_STATUS NPETSEC_ReadImeiStr(char *text)
{
    return NPETSEC_ReadImeiStrEx(0, text);
}

//
// NPETSEC_ReadMeidRaw (original 0x1c970): 7 raw MEID bytes.
//

extern "C" NPETSEC_STATUS NPETSEC_ReadMeidRaw(uint8_t *meid)
{
    return boundary([&]() {
        enter_export("NPETSEC_ReadMeidRaw");

        unsigned char value[NPC_VALUE_SIZE];
        memset(value, 0xcc, sizeof(value));
        read_identity("MEID", value);
        memcpy_s(meid, 7, value, 7);
    });
}

//
// NPETSEC_ReadMeidStr (original 0x1c7d4): 14 lowercase hex digits.
//

extern "C" NPETSEC_STATUS NPETSEC_ReadMeidStr(char *text)
{
    return boundary([&]() {
        enter_export("NPETSEC_ReadMeidStr");

        unsigned char raw[12];
        memset(raw, 0xcc, sizeof(raw));

        if (NPETSEC_ReadMeidRaw(raw) != 0) {
            throw Error(g_last_error_code, g_last_error_message);
        }

        int length = 0;

        for (int index = 0; index < 7; ++index) {
            const unsigned char high = raw[index] >> 4;
            const unsigned char low = raw[index] & 0xf;
            text[length] = static_cast<char>((high < 10 ? '0' : 'a' - 10) + high);
            text[length + 1] = static_cast<char>((low < 10 ? '0' : 'a' - 10) + low);
            length += 2;
        }

        text[length] = 0;
    });
}

//
// NPETSEC_ReadBtId (original 0x1c6a4): BT address, byte order reversed.
//

extern "C" NPETSEC_STATUS NPETSEC_ReadBtId(uint8_t *address)
{
    return boundary([&]() {
        enter_export("NPETSEC_ReadBtId");

        unsigned char value[NPC_VALUE_SIZE];
        memset(value, 0xcc, sizeof(value));
        read_identity("BT_ID", value);

        for (int index = 0; index < MAC_ADDRESS_SIZE; ++index) {
            address[5 - index] = value[index];
        }
    });
}

//
// NPETSEC_ReadWlanId (original 0x1c504): WLAN address 0..3, reversed.  The
// index is checked before the NPC is touched.
//

extern "C" NPETSEC_STATUS NPETSEC_ReadWlanId(uint32_t index, uint8_t *address)
{
    return boundary([&]() {
        enter_export("NPETSEC_ReadWlanId");

        static const char *const names[] = {"WLAN_ID", "WLAN2ID", "WLAN3ID", "WLAN4ID"};

        if (index > 3) {
            throw Error(30002, "Invalid WlanId index specified.");
        }

        unsigned char value[NPC_VALUE_SIZE];
        memset(value, 0xcc, sizeof(value));
        read_identity(names[index], value);

        for (int position = 0; position < MAC_ADDRESS_SIZE; ++position) {
            address[5 - position] = value[position];
        }
    });
}

//
// NPETSEC_QcValidateNpCertificate (original 0x1f0b0): store the NPC/Qualcomm
// cross-check result (1 = every identifier matched).  The NPC object is
// built with extra word 1; no output pointer check.
//

extern "C" NPETSEC_STATUS NPETSEC_QcValidateNpCertificate(uint32_t *valid)
{
    return boundary([&]() {
        enter_export("NPETSEC_QcValidateNpCertificate");

        Npc npc(g_channel, 1);
        *valid = npc_validate_identities(&npc) ? 1 : 0;
    });
}

//
// NPETSEC_ImportNpCertificate (original 0x192dc): replace the NPC and
// provision its identities to the Qualcomm side.
//

extern "C" NPETSEC_STATUS NPETSEC_ImportNpCertificate(const void *certificate, uint32_t length)
{
    return boundary([&]() {
        enter_export("NPETSEC_ImportNpCertificate");

        if (!certificate) {
            throw Error(30002, "cert is null.");
        }

        Npc npc(g_channel, 0);
        npc_import_and_provision(&npc, certificate, length);
    });
}

//
// NPETSEC_QcImportNpCertificate (original 0x1f294): replace the NPC only.
//

extern "C" NPETSEC_STATUS NPETSEC_QcImportNpCertificate(const void *certificate, uint32_t length)
{
    return boundary([&]() {
        enter_export("NPETSEC_QcImportNpCertificate");

        if (!certificate) {
            throw Error(30002, "cert is null.");
        }

        Npc npc(g_channel, 1);
        npc_import_and_provision(&npc, certificate, length);
    });
}

//
// NPETSEC_QcProvisionNpCertificate (original 0x1f194): provision the
// current NPC identities, then set provisioned-feature bit 2.
//

extern "C" NPETSEC_STATUS NPETSEC_QcProvisionNpCertificate(void)
{
    return boundary([&]() {
        enter_export("NPETSEC_QcProvisionNpCertificate");

        Npc npc(g_channel, 1);
        npc_provision(&npc);

        LogContext features("ProvisionedFeatures");
        set_feature_bit(g_channel, NPC_PROVISIONED_FEATURE_BIT);
    });
}
