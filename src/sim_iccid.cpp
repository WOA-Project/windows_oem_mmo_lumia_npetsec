//
// SIM ICCID through QMI UIM (original 0x41c10..0x41ea0).
//
// IcId (original 0x41ea0/0x41e3c): {QmiC, LogContext "IcId", per-card
// {present, inserted} flags for two cards}.  Construction connects the
// client and records which of the (at most two) cards are present and
// inserted (card state 1).
//

#include "qmi_client.h"
#include "lifecycle_internal.h"
#include <stdio.h>
#include <string.h>

namespace npetsec {

#define ICCID_FILE_ID 0x2fe2
#define ICCID_SIZE 10
#define UIM_MAX_CARDS 2
#define UIM_CARD_STATE_PRESENT 1
#define UIM_SESSION_CARD_SLOT_1 6
#define UIM_SESSION_CARD_SLOT_2 7
#define UIM_CARD_INFO_SIZE 0x274

static const unsigned char iccid_path[2] = {0x00, 0x3f};    // MF 3F00

struct IcIdCard {
    uint32_t present;
    uint32_t inserted;
};

struct IcId {
    QmiClient qmi;
    LogContext log;
    IcIdCard cards[UIM_MAX_CARDS];
    IcId();
};

IcId::IcId() : log("IcId")
{
    qmi_connect(&qmi);
    memset(cards, 0, sizeof(cards));

    unsigned char status[0x4f4] = {};
    qmi_get_card_status(&qmi, status);

    uint32_t count;
    memcpy(&count, status + 8, sizeof(count));

    if (count > UIM_MAX_CARDS) {
        char message[100];
        sprintf_s(message, "Overflow of maximum supported cards.");
        throw Error(10001, message);
    }

    for (uint32_t index = 0; index < count; ++index) {
        // "Card %d state: %d"
        cards[index].present = 1;
        uint32_t state;
        memcpy(&state, status + 0xc + index * UIM_CARD_INFO_SIZE, sizeof(state));

        if (state == UIM_CARD_STATE_PRESENT) {
            cards[index].inserted = 1;
        }
    }
}

//
// Original 0x41c10: session type of a card (0 = slot 1, 1 = slot 2).
//
static uint32_t iccid_session_type(IcId *self, uint32_t card)
{
    char message[100];
    uint32_t session;

    if (card == 0) {
        session = UIM_SESSION_CARD_SLOT_1;
    } else if (card == 1) {
        session = UIM_SESSION_CARD_SLOT_2;
    } else {
        sprintf_s(message, "Unsupported SIM card id: %d", static_cast<int32_t>(card));
        throw Error(30002, message);
    }

    if (self->cards[card].present == 0) {
        sprintf_s(message, "This device does not appear to have cardId %d", static_cast<int32_t>(card));
        throw Error(30002, message);
    }

    if (self->cards[card].inserted == 0) {
        sprintf_s(message, "There appears to be no card in slot %d", static_cast<int32_t>(card));
        throw Error(20002, message);
    }

    return session;
}

//
// Original 0x41dd8: raw EF ICCID (3F00/2FE2), at most 10 bytes.
//
static void iccid_read_raw(IcId *self, uint32_t card, void *iccid)
{
    uint32_t length = ICCID_SIZE;
    const uint32_t session = iccid_session_type(self, card);
    qmi_read_transparent(&self->qmi, session, iccid_path, sizeof(iccid_path), ICCID_FILE_ID, iccid, &length);
}

//
// Original 0x41cd8: ICCID digits; each byte is two swapped BCD digits and
// 0xF nibbles are skipped.  A shorter file leaves the checked-image 0xCC
// fill in the remaining bytes, which are converted as well (original).
//
static void iccid_read_text(IcId *self, uint32_t card, char *text)
{
    unsigned char raw[16];
    memset(raw, 0xcc, sizeof(raw));
    iccid_read_raw(self, card, raw);

    int length = 0;

    for (int index = 0; index < ICCID_SIZE; ++index) {
        if ((raw[index] & 0xf) != 0xf) {
            text[length++] = static_cast<char>((raw[index] & 0xf) + '0');
        }

        if ((raw[index] >> 4) != 0xf) {
            text[length++] = static_cast<char>((raw[index] >> 4) + '0');
        }
    }

    text[length] = 0;
}

}

using namespace npetsec;

//
// NPETSEC_ReadSimIccId (original 0x15528): raw 10-byte ICCID of card 0/1.
// The original's "ICC_ID size mismatch." check is compiled out (an
// unconditional branch skips it).  No output pointer check.
//

extern "C" NPETSEC_STATUS NPETSEC_ReadSimIccId(uint32_t card, uint8_t *iccid)
{
    return boundary([&]() {
        enter_export("NPETSEC_ReadSimIccId");

        IcId reader;
        iccid_read_raw(&reader, card, iccid);
    });
}

//
// NPETSEC_ReadSimIccIdStr (original 0x15424): ICCID as a digit string (up
// to 20 digits and the terminator).
//

extern "C" NPETSEC_STATUS NPETSEC_ReadSimIccIdStr(uint32_t card, char *text)
{
    return boundary([&]() {
        enter_export("NPETSEC_ReadSimIccIdStr");

        IcId reader;
        iccid_read_text(&reader, card, text);
    });
}
