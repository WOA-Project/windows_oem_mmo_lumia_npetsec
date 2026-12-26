//
// Qualcomm NV items: legacy items through DIAG subsystem NV (0x30) extended
// read/write, RF NV items (ids 20000..40000) as EFS item files under
// /nv/item_files/rfnv.
//

#include "qc_diag.h"
#include <stdio.h>
#include <string.h>

namespace npetsec {

#define DIAG_SUBSYS_CMD_F 0x4b           // subsystem dispatch command code
#define DIAG_SUBSYS_NV 0x30

enum DiagNvCommand : uint16_t {
    DiagNvReadExtended = 1,
    DiagNvWriteExtended = 2
};

enum DiagNvStatus : uint16_t {
    NvDone = 0,
    NvBusy = 4,
    NvFull = 3,
    NvNotActive = 5,
    NvReadOnly = 7,
    NvSecureModeDenied = 0x96
};

#define NV_ITEM_DATA_SIZE 0x80
#define NV_PACKET_SIZE 0x8a
#define NV_REPLY_STATUS_OFFSET 0x88
#define NV_WRITE_ATTEMPTS 3
#define NV_WRITE_RETRY_DELAY 150

#define RFNV_FIRST_ITEM 20000
#define RFNV_LAST_ITEM 40000
#define RFNV_ITEM_WRITE_LIMIT 0x41

static Error nv_error(int32_t code, const char *format, uint32_t value)
{
    char message[160];
    sprintf_s(message, format, value);
    return Error(code, message);
}

static void nv_packet(unsigned char (&packet)[NV_PACKET_SIZE], DiagNvCommand command,
                      uint16_t item, uint16_t context, const void *data)
{
    //
    // The two bytes after the payload are never written (checked-image
    // stack fill).
    //

    memset(packet, 0xcc, sizeof(packet));
    packet[0] = DIAG_SUBSYS_CMD_F;
    packet[1] = DIAG_SUBSYS_NV;
    memcpy(packet + 2, &command, sizeof(uint16_t));
    memcpy(packet + 4, &item, sizeof(item));
    memcpy(packet + 6, &context, sizeof(context));
    memcpy_s(packet + 8, NV_ITEM_DATA_SIZE, data, NV_ITEM_DATA_SIZE);
}

static uint16_t nv_status(const unsigned char *reply)
{
    uint16_t status;
    memcpy(&status, reply + NV_REPLY_STATUS_OFFSET, sizeof(status));
    return status;
}

//
// Original 0x40fa8: Nv::ReadItem.  The 0x80-byte buffer is sent as the
// request payload (indexed items carry their index in byte 0) and receives
// the item value.
//
void nv_read_item(QcDiagNv *nv, uint16_t item, uint16_t context, void *data)
{
    unsigned char packet[NV_PACKET_SIZE];
    unsigned char reply[QC_DIAG_MAX_RX_MESSAGE_SIZE];
    memset(reply, 0xcc, sizeof(reply));

    nv_packet(packet, DiagNvReadExtended, item, context, data);
    diag_command_run(&nv->command, packet, sizeof(packet), reply);

    if (reply[0] == DIAG_SUBSYS_CMD_F && nv_status(reply) == NvDone) {
        memcpy_s(data, NV_ITEM_DATA_SIZE, reply + 8, NV_ITEM_DATA_SIZE);
        return;
    }

    if (reply[0] != DIAG_SUBSYS_CMD_F) {
        throw nv_error(50001, "Nv item read request error; response %d.", reply[0]);
    }

    if (nv_status(reply) == NvNotActive) {
        throw Error(50006, "NV reading failed - item value has not been written.");
    }

    throw nv_error(50001, "NV reading returned error status (%d).", nv_status(reply));
}

#define NV_UE_IMEI_I 0x226
#define NV_MEID_I 0x797
#define IMEI_SIZE 8
#define MEID_SIZE 7

//
// Original 0x4161c: IMEI NV item (550) of SIM context 0/1 read with a zero
// payload.  The value is copied from reply offset 9 (after the length
// byte).  Status 5 means not provisioned.
//
void imei_read(QcDiagImei *reader, uint16_t context)
{
    unsigned char packet[NV_PACKET_SIZE];
    unsigned char reply[QC_DIAG_MAX_RX_MESSAGE_SIZE];
    const unsigned char zero[NV_ITEM_DATA_SIZE] = {};
    memset(reply, 0xcc, sizeof(reply));

    nv_packet(packet, DiagNvReadExtended, NV_UE_IMEI_I, context, zero);
    diag_command_run(&reader->command, packet, sizeof(packet), reply);

    if (reply[0] != DIAG_SUBSYS_CMD_F || (nv_status(reply) != NvDone && nv_status(reply) != NvNotActive)) {
        throw Error(50001, "IMEI reading returned error status.");
    }

    if (nv_status(reply) == NvNotActive) {
        throw Error(30003, "Diag indicates no IMEI has yet been provisioned.");
    }

    memcpy_s(reader->imei, IMEI_SIZE, reply + 9, IMEI_SIZE);
}

//
// Original 0x418b8: the NPC IMEI with the low nibble of byte 0 forced to
// 0xA (the IMEI type digit) must equal the NV value.
//
bool imei_matches(QcDiagImei *reader, const void *npc_value)
{
    unsigned char expected[IMEI_SIZE];
    memcpy_s(expected, IMEI_SIZE, npc_value, IMEI_SIZE);
    expected[0] = static_cast<unsigned char>((expected[0] & 0xf0) | 0x0a);
    return memcmp(reader->imei, expected, IMEI_SIZE) == 0;
}

//
// Original 0x412a0: MEID NV item (1943) read with the checked-image 0xCC
// payload; the first seven value bytes are stored reversed.
//
void meid_read(QcDiagMeid *reader)
{
    unsigned char data[NV_ITEM_DATA_SIZE];
    memset(data, 0xcc, sizeof(data));

    nv_read_item(&reader->nv, NV_MEID_I, 0, data);

    for (uint32_t index = 0; index < MEID_SIZE; ++index) {
        reader->meid[MEID_SIZE - 1 - index] = data[index];
    }
}

//
// Original 0x41460: NV MEID equals the NPC MEID.
//
bool meid_matches(QcDiagMeid *reader, const void *npc_value)
{
    return memcmp(reader->meid, npc_value, MEID_SIZE) == 0;
}

//
// Original 0x414c8: IMEI NV item (550) write for SIM context 0/1/2.  The
// payload is the length byte 8 and the eight IMEI bytes; the rest of the
// payload keeps the checked-image 0xCC fill.  No retry.
//
void imei_write(QcDiagImei *reader, uint16_t context)
{
    unsigned char data[NV_ITEM_DATA_SIZE];
    unsigned char packet[NV_PACKET_SIZE];
    unsigned char reply[QC_DIAG_MAX_RX_MESSAGE_SIZE];
    memset(data, 0xcc, sizeof(data));
    memset(reply, 0xcc, sizeof(reply));

    data[0] = IMEI_SIZE;
    memcpy_s(data + 1, NV_ITEM_DATA_SIZE - 1, reader->imei, IMEI_SIZE);
    nv_packet(packet, DiagNvWriteExtended, NV_UE_IMEI_I, context, data);
    diag_command_run(&reader->command, packet, sizeof(packet), reply);

    if (reply[0] != DIAG_SUBSYS_CMD_F || nv_status(reply) != NvDone) {
        throw Error(50001, "IMEI writing returned error status.");
    }
}

//
// Original 0x4186c: IMEI to provision, with the type digit (low nibble of
// byte 0) forced to 0xA.
//
void imei_set_value(QcDiagImei *reader, const void *npc_value)
{
    memcpy_s(reader->imei, IMEI_SIZE, npc_value, IMEI_SIZE);
    reader->imei[0] = static_cast<unsigned char>((reader->imei[0] & 0xf0) | 0x0a);
}

//
// Original 0x411fc: MEID NV item (1943) write; the seven stored bytes go
// back in reversed order into a zeroed payload (retried NV write).
//
void meid_write(QcDiagMeid *reader)
{
    unsigned char data[NV_ITEM_DATA_SIZE];
    memset(data, 0, sizeof(data));

    for (uint32_t index = 0; index < MEID_SIZE; ++index) {
        data[index] = reader->meid[MEID_SIZE - 1 - index];
    }

    nv_write_item(&reader->nv, NV_MEID_I, 0, data);
}

//
// Original 0x40ccc: Nv::WriteItem, retried (150 ms apart) while the modem
// reports busy.
//
void nv_write_item(QcDiagNv *nv, uint16_t item, uint16_t context, const void *data)
{
    unsigned char packet[NV_PACKET_SIZE];
    unsigned char reply[QC_DIAG_MAX_RX_MESSAGE_SIZE];
    memset(reply, 0xcc, sizeof(reply));

    nv_packet(packet, DiagNvWriteExtended, item, context, data);

    for (uint32_t attempts = NV_WRITE_ATTEMPTS;;) {
        if (attempts == 0) {
            const uint32_t value = reply[0] == DIAG_SUBSYS_CMD_F ? nv_status(reply) : reply[0];
            throw nv_error(50001, "NV writing returned error (%d), retries exhausted.", value);
        }

        --attempts;
        diag_command_run(&nv->command, packet, sizeof(packet), reply);

        if (reply[0] == DIAG_SUBSYS_CMD_F && nv_status(reply) == NvDone) {
            return;
        }

        if (reply[0] != DIAG_SUBSYS_CMD_F) {
            if (reply[0] == 'B') {
                throw Error(50002, "Writing NV item failed because SPC is locked.");
            }

            throw nv_error(50001, "NV writing returned error (%d).", reply[0]);
        }

        switch (nv_status(reply)) {
        case NvReadOnly:
            throw Error(50005, "NV item already present, may not be overwritten.");

        case NvFull:
            throw Error(50001, "NV item storage space is full.");

        case NvSecureModeDenied:
            throw Error(20007, "NV item write access denied due to secure mode.");

        case NvBusy:
            //
            // "NV writing failed with %d, going to retry..."
            //

            driver_api.sleep(NV_WRITE_RETRY_DELAY);
            break;

        default:
            throw nv_error(50001, "NV writing returned error (%d).", nv_status(reply));
        }
    }
}

static bool rfnv_item(uint16_t item)
{
    return item >= RFNV_FIRST_ITEM && item <= RFNV_LAST_ITEM;
}

static void rfnv_path(char (&path)[0x100], uint16_t item, uint16_t context)
{
    if (context != 0) {
        throw nv_error(30002, "ContextId != 0 not supported for RFNV items.", context);
    }

    sprintf_s(path, "/nv/item_files/rfnv/%8.8d", item);
}

//
// Original 0x25290: Qc::ReadNvItem.
//
void qc_read_nv_item(Qc *qc, uint16_t item, uint16_t context, void *data, uint32_t *length)
{
    if (!rfnv_item(item)) {
        if (*length < NV_ITEM_DATA_SIZE) {
            throw nv_error(20010, "NV data buffer too small.", *length);
        }

        QcDiagNv nv;
        nv_read_item(&nv, item, context, data);
        *length = NV_ITEM_DATA_SIZE;
        return;
    }

    char path[0x100];
    rfnv_path(path, item, context);
    qc_read_efs_file(qc, path, data, length);
}

//
// Original 0x25478: Qc::WriteNvItem.
//
void qc_write_nv_item(Qc *qc, uint16_t item, uint16_t context, const void *data, uint32_t length)
{
    if (!rfnv_item(item)) {
        if (length > NV_ITEM_DATA_SIZE) {
            throw nv_error(30002, "NV data too large.", length);
        }

        QcDiagNv nv;
        unsigned char value[NV_ITEM_DATA_SIZE];
        memset(value, 0, sizeof(value));
        memcpy_s(value, sizeof(value), data, length);
        nv_write_item(&nv, item, context, value);
        return;
    }

    char path[0x100];
    rfnv_path(path, item, context);

    if (length < RFNV_ITEM_WRITE_LIMIT) {
        qc_write_efs_item_file(qc, path, data, length);
    } else {
        qc_write_efs_data_file(qc, path, data, length);
    }
}

//
// Original 0x251fc / 0x253e4: subscription id 0..2 is the NV context.
//
static uint16_t subscription_context(uint16_t subscription)
{
    if (subscription > 2) {
        throw nv_error(30002, "Unsupported subscription-id specified.", subscription);
    }

    return subscription;
}

//
// Original 0x251fc.
//
void qc_read_nv_item_subscription(Qc *qc, uint16_t item, uint16_t subscription, void *data, uint32_t *length)
{
    qc_read_nv_item(qc, item, subscription_context(subscription), data, length);
}

//
// Original 0x253e4.
//
void qc_write_nv_item_subscription(Qc *qc, uint16_t item, uint16_t subscription, const void *data,
                                   uint32_t length)
{
    qc_write_nv_item(qc, item, subscription_context(subscription), data, length);
}

//
// Original 0x40b50: DIAG_SPC_F (0x41) with the six SPC digits.  The reply
// echoes 0x41 and carries a non-zero byte when the code was accepted.
//
#define DIAG_SPC_F 0x41
#define SPC_DIGITS 6

//
// Original 0x40b50.
//
static void nv_send_spc(QcDiagNv *nv, const char *code)
{
    unsigned char request[8];
    unsigned char reply[QC_DIAG_MAX_RX_MESSAGE_SIZE];
    memset(request, 0xcc, sizeof(request));
    memset(reply, 0xcc, sizeof(reply));

    request[0] = DIAG_SPC_F;
    memcpy_s(request + 1, SPC_DIGITS, code, SPC_DIGITS);
    diag_command_run(&nv->command, request, 1 + SPC_DIGITS, reply);

    if (reply[0] != DIAG_SPC_F) {

        //
        // "Unlock SPC response error: %d"
        //

        throw nv_error(50001, "Spc unlock request response error (%d).", reply[0]);
    }

    //
    // "Result code from modem: 0x%2.2x"
    //

    if (reply[1] == 0) {
        throw Error(50002, "Unlock SPC code error.");
    }

    //
    // "SPC unlocked."
    //
}

//
// Original 0x250f8: Qc::SpcUnlock.  (Its "Spc code length mismatch." throw
// is unreachable in the original.)
//
void qc_spc_unlock(Qc *, const char *code)
{
    QcDiagNv nv;
    nv_send_spc(&nv, code);
}

}

using namespace npetsec;

//
// Original 0x1ab3c.
//
extern "C" NPETSEC_STATUS NPETSEC_QcNvItemRead(uint32_t item, uint32_t context, void *data,
                                               uint32_t *data_length)
{
    return boundary([&]() {
        enter_export("NPETSEC_QcNvItemRead");

        if (!data) {
            throw Error(30002, "data is null.");
        }

        if (!data_length) {
            throw Error(30002, "dataLength is null.");
        }

        Qc qc(g_channel);
        memset(data, 0, *data_length);
        qc_read_nv_item(&qc, static_cast<uint16_t>(item), static_cast<uint16_t>(context), data,
                        data_length);
    });
}

//
// Original 0x1a86c.
//
extern "C" NPETSEC_STATUS NPETSEC_QcNvItemIndexedRead(uint32_t item, uint32_t context,
                                                      uint8_t index, uint8_t *data,
                                                      uint32_t *data_length)
{
    return boundary([&]() {
        enter_export("NPETSEC_QcNvItemIndexedRead");

        if (!data) {
            throw Error(30002, "data is null.");
        }

        if (!data_length) {
            throw Error(30002, "dataLength is null.");
        }

        Qc qc(g_channel);
        memset(data, 0, *data_length);
        data[0] = index;
        qc_read_nv_item(&qc, static_cast<uint16_t>(item), static_cast<uint16_t>(context), data,
                        data_length);
    });
}

//
// Original 0x1adc0.
//
extern "C" NPETSEC_STATUS NPETSEC_QcNvItemWrite(uint32_t item, uint32_t context,
                                                const void *data, uint32_t data_length)
{
    return boundary([&]() {
        enter_export("NPETSEC_QcNvItemWrite");

        if (!data) {
            throw Error(30002, "data is null.");
        }

        Qc qc(g_channel);
        qc_write_nv_item(&qc, static_cast<uint16_t>(item), static_cast<uint16_t>(context), data,
                         data_length);
    });
}

//
// Original 0x1a9c8.
//
extern "C" NPETSEC_STATUS NPETSEC_QcSubscriptionNvItemRead(uint32_t item,
                                                           const uint16_t *subscription,
                                                           void *data, uint32_t *data_length)
{
    return boundary([&]() {
        enter_export("NPETSEC_QcSubscriptionNvItemRead");

        if (!data) {
            throw Error(30002, "data is null.");
        }

        if (!data_length) {
            throw Error(30002, "dataLength is null.");
        }

        Qc qc(g_channel);
        memset(data, 0, *data_length);

        if (!subscription) {
            qc_read_nv_item(&qc, static_cast<uint16_t>(item), 0, data, data_length);
        } else {
            qc_read_nv_item_subscription(&qc, static_cast<uint16_t>(item), *subscription, data, data_length);
        }
    });
}

//
// Original 0x1a6ec.
//
extern "C" NPETSEC_STATUS NPETSEC_QcSubscriptionNvItemIndexedRead(uint32_t item,
                                                                  const uint16_t *subscription,
                                                                  uint8_t index, uint8_t *data,
                                                                  uint32_t *data_length)
{
    return boundary([&]() {
        enter_export("NPETSEC_QcSubscriptionNvItemIndexedRead");

        if (!data) {
            throw Error(30002, "data is null.");
        }

        if (!data_length) {
            throw Error(30002, "dataLength is null.");
        }

        Qc qc(g_channel);
        memset(data, 0, *data_length);
        data[0] = index;

        if (!subscription) {
            qc_read_nv_item(&qc, static_cast<uint16_t>(item), 0, data, data_length);
        } else {
            qc_read_nv_item_subscription(&qc, static_cast<uint16_t>(item), *subscription, data, data_length);
        }
    });
}

//
// Original 0x1ac8c.
//
extern "C" NPETSEC_STATUS NPETSEC_QcSubscriptionNvItemWrite(uint32_t item,
                                                            const uint16_t *subscription,
                                                            const void *data,
                                                            uint32_t data_length)
{
    return boundary([&]() {
        enter_export("NPETSEC_QcSubscriptionNvItemWrite");

        if (!data) {
            throw Error(30002, "data is null.");
        }

        Qc qc(g_channel);

        if (!subscription) {
            qc_write_nv_item(&qc, static_cast<uint16_t>(item), 0, data, data_length);
        } else {
            qc_write_nv_item_subscription(&qc, static_cast<uint16_t>(item), *subscription, data, data_length);
        }
    });
}
