//
// self_test.cpp
//
// NPETSEC_ValidatePublicSecureData: the production self test of the public
// secure data.  Fifteen checks run in a fixed order; each passing check sets
// its bit in the caller's status block and a failing one clears *valid.
// Checks selected by the caller's mask byte may fail without clearing *valid
// when their mask bit is not set (their status bit is then set anyway).
//
// Every check except the device variant check catches Error (logging it)
// and reports failure instead of propagating it.
//

#include "ased_internal.h"
#include "devcert.h"
#include "lifecycle_internal.h"
#include "platform_api.h"
#include "production_flags.h"
#include "qc_diag.h"
#include "ssd.h"
#include <memory>
#include <string.h>

namespace npetsec {

//
// Original object 0x8960/0x8ad8: {LogContext "SelfTest", borrowed channel}.
//

struct SelfTest {
    LogContext log;
    Channel *channel;
    explicit SelfTest(Channel *transport) : log("SelfTest"), channel(transport) {}
};

//
// Status block bits (bytes 6 and 7 of the caller's buffer).
//

#define SELF_TEST_STATUS_BYTE0 6
#define SELF_TEST_STATUS_BYTE1 7

enum SelfTestStatus0 : uint8_t {
    SelfTestDeviceVariant = 0x02,
    SelfTestMirrorLink = 0x04,
    SelfTestRpmbLabelFlags = 0x08,
    SelfTestUefiCertificates = 0x10,
    SelfTestOpm = 0x20,
    SelfTestHdcp2 = 0x40,
    SelfTestPanelCheck = 0x80
};

enum SelfTestStatus1 : uint8_t {
    SelfTestGoldenCopy = 0x01,
    SelfTestNpcIdentifiers = 0x02,
    SelfTestSilverCopy = 0x04,
    SelfTestCaPa = 0x08,
    SelfTestProductionDone = 0x10,
    SelfTestSsdHash = 0x20,
    SelfTestHaltSubscription = 0x40,
    SelfTestPvk = 0x80
};

//
// Caller mask bits: a failing optional check only clears *valid when its
// bit is set.
//

enum SelfTestRequired : uint8_t {
    SelfTestRequireHdcp2 = 0x01,
    SelfTestRequireOpm = 0x02,
    SelfTestRequireUefiCertificates = 0x04,
    SelfTestRequireRpmbLabelFlags = 0x08,
    SelfTestRequirePanelCheck = 0x10,
    SelfTestRequireGoldenCopy = 0x20
};

#define DPP_PVK "\\Microsoft\\Microsoft.PVK"
#define DPP_SILVER_COPY "\\MMO\\customer_nvi_log.txt"
#define DPP_FSG_HASH "\\MMO\\fsghash.bin"

#define EFS_PANEL_CHECK "/nokpanel.chk"
#define EFS_HALT_SUBSCRIPTION "/nv/item_files/modem/uim/mmgsdi/halt_subscription"

#define PERMANENT_ITEM_RPMB_LABEL_FLAGS 1
#define RPMB_LABEL_FLAGS_PROVISIONED 0xff

static const unsigned char PANEL_CHECK_MAGIC[10] = {0xfa, 0xc1, 0x0a, 0xba, 0xbe,
                                                    0x6e, 0x6f, 0x6b, 0x69, 0x61};

//
// Original 0x2c548: Sprint variants must have the MSL (SP code) and OTKSL
// provisioned.  The public exports are called, so their failures are
// reported through the last-error state and only logged here.
//
// As in the original, the OTKSL step calls NPETSEC_QcNvSetOtksl (not a
// getter) with an uninitialized local buffer, which keeps the checked
// image's 0xCC stack fill.
//

static uint32_t selftest_device_variant(SelfTest *)
{
    uint32_t sprint = 0;
    uint32_t valid = 1;
    char sp_code[16];
    unsigned char otksl[20];

    memset(sp_code, 0xcc, sizeof(sp_code));
    memset(otksl, 0xcc, sizeof(otksl));

    if (NPETSEC_IsDeviceVariant(0, &sprint) != 0) {

        //
        // "Unable to determine device variant: sprint"
        //

        return 0;
    }

    if (sprint) {
        if (NPETSEC_QcNvGetSpCode(sp_code) != 0) {

            //
            // "QC MSL not provisioned in a Sprint device variant."
            //

            valid = 0;
        }

        if (NPETSEC_QcNvSetOtksl(otksl) != 0) {

            //
            // "QC OTKSL not provisioned in a Sprint device variant."
            //

            valid = 0;
        }
    }

    return valid;
}

//
// Original 0x2bc9c: MirrorLink data ("Validating MirrorLink failed").
//

static uint32_t selftest_mirrorlink(SelfTest *self)
{
    try {
        Ased ased(self->channel);
        return ased_validate_mirrorlink(&ased);
    } catch (const Error &) {
        return 0;
    }
}

//
// Original 0x2c458: the RPMB label flags (permanent item 1) must read 0xff
// ("Unexpected value RPMB in label flags: %2.2x"; read failures: "Unable
// to read RPMB label flags").
//

static uint32_t selftest_rpmb_label_flags(SelfTest *self)
{
    unsigned char flags[4];
    uint32_t size = 1;

    memset(flags, 0xcc, sizeof(flags));

    try {
        read_permanent_item(self->channel, PERMANENT_ITEM_RPMB_LABEL_FLAGS, flags, &size);
    } catch (const Error &) {
        return 0;
    }

    return flags[0] == RPMB_LABEL_FLAGS_PROVISIONED;
}

//
// Original 0x2c2e8: the modem EFS panel check file holds the 10-byte
// marker ("Unable to read the panel NVI check file").
//

static uint32_t selftest_panel_check(SelfTest *self)
{
    unsigned char data[16];
    uint32_t size = sizeof(PANEL_CHECK_MAGIC);

    memset(data, 0xcc, sizeof(data));

    try {
        Qc qc(self->channel);
        qc_read_efs_item_file(&qc, EFS_PANEL_CHECK, data, &size);
    } catch (const Error &) {
        return 0;
    }

    return size == sizeof(PANEL_CHECK_MAGIC) &&
           !memcmp(data, PANEL_CHECK_MAGIC, sizeof(PANEL_CHECK_MAGIC));
}

//
// Original 0x2c220: production UEFI certificates ("Validating UEFI certs
// failed").
//

static uint32_t selftest_uefi_certs(SelfTest *self)
{
    try {
        Uefi uefi(self->channel);
        return uefi_validate_production_certs(&uefi);
    } catch (const Error &) {
        return 0;
    }
}

//
// Original 0x2c154: HDCP2 integrity ("Validating HDCP2 failed").
//

static uint32_t selftest_hdcp2(SelfTest *self, uint32_t required)
{
    try {
        Ased ased(self->channel);
        return ased_validate_hdcp2(&ased, required);
    } catch (const Error &) {
        return 0;
    }
}

//
// Original 0x2c088: OPM integrity, required ("Validating OPM failed").
//

static uint32_t selftest_opm(SelfTest *self)
{
    try {
        Ased ased(self->channel);
        return ased_validate_opm(&ased, 1);
    } catch (const Error &) {
        return 0;
    }
}

//
// Original 0x2ba88: the FSG partition must still hash to the digest stored
// when the golden copy was made ("Checking golden copy against hash
// failed").
//

static uint32_t selftest_golden_copy(SelfTest *self)
{
    try {
        const uint32_t size = dpp_file_size(self->channel, DPP_FSG_HASH);
        std::unique_ptr<unsigned char[]> stored(new unsigned char[size]);
        dpp_read_file(self->channel, DPP_FSG_HASH, 0, stored.get(), size);

        LogContext partition("Partition");
        uint32_t digest_size = 0;
        std::unique_ptr<unsigned char[]> digest(
            hash_partition(&partition, PARTITION_TYPE_FSG, &digest_size));

        return digest_size == size && !memcmp(digest.get(), stored.get(), size);
    } catch (const Error &) {
        return 0;
    }
}

//
// Original 0x2b71c: the silver copy (\MMO\customer_nvi_log.txt) must
// contain a JSON-like element {"ID": 6853, or {"ID": 6853}.  A missing
// silver copy passes ("No silvercopy present"); a read failure fails
// ("Unable to read the silvercopy").
//
// The scan is a byte state machine: outside an object only '{' advances;
// inside one, a quoted key other than ID returns to the object state and
// '}' leaves it; spaces are allowed around ':' and after the value.
//

enum SilverCopyState : uint32_t {
    SilverCopyOutside,
    SilverCopyObject,
    SilverCopyKeyI,
    SilverCopyKeyD,
    SilverCopyKeyEnd,
    SilverCopyColon,
    SilverCopyValue6,
    SilverCopyValue8,
    SilverCopyValue5,
    SilverCopyValue3,
    SilverCopyValueEnd
};

//
// Original 0x2b71c.
//
static uint32_t selftest_silver_copy(SelfTest *self)
{
    uint32_t size;

    try {
        size = dpp_file_size(self->channel, DPP_SILVER_COPY);
    } catch (const Error &) {
        return 1;
    }

    std::unique_ptr<unsigned char[]> data(new unsigned char[size]);

    try {
        dpp_read_file(self->channel, DPP_SILVER_COPY, 0, data.get(), size);
    } catch (const Error &) {
        return 0;
    }

    uint32_t state = SilverCopyOutside;
    const unsigned char *cursor = data.get();

    for (uint32_t remaining = size; remaining; --remaining, ++cursor) {
        const unsigned char c = *cursor;

        switch (state) {
        case SilverCopyOutside:
            state = c == '{' ? state + 1 : SilverCopyOutside;
            break;

        case SilverCopyObject:
            if (c == '"') {
                ++state;
            } else if (c == '}') {
                state = SilverCopyOutside;
            }
            break;

        case SilverCopyKeyI:
            state = c == 'I' ? state + 1 : SilverCopyObject;
            break;

        case SilverCopyKeyD:
            state = c == 'D' ? state + 1 : SilverCopyObject;
            break;

        case SilverCopyKeyEnd:
            state = c == '"' ? state + 1 : SilverCopyObject;
            break;

        case SilverCopyColon:
            if (c != ' ') {
                state = c == ':' ? state + 1 : SilverCopyOutside;
            }
            break;

        case SilverCopyValue6:
            if (c != ' ') {
                state = c == '6' ? state + 1 : SilverCopyOutside;
            }
            break;

        case SilverCopyValue8:
            state = c == '8' ? state + 1 : SilverCopyOutside;
            break;

        case SilverCopyValue5:
            state = c == '5' ? state + 1 : SilverCopyOutside;
            break;

        case SilverCopyValue3:
            state = c == '3' ? state + 1 : SilverCopyOutside;
            break;

        case SilverCopyValueEnd:
            if (c == ',' || c == '}') {
                return 1;
            }

            if (c != ' ') {
                state = SilverCopyOutside;
            }
            break;
        }
    }

    //
    // "The silver copy does not contain the version element 6853!"
    //

    return 0;
}

//
// Original 0x2bfbc: NPC identifiers against the Qualcomm provisioning
// ("Validating NPC failed").
//

static uint32_t selftest_npc(SelfTest *self)
{
    try {
        return validate_npc_identifiers(self->channel);
    } catch (const Error &) {
        return 0;
    }
}

//
// Original 0x2bef4: device certificate against the labeling CA
// ("Validating device certificate failed").
//

static uint32_t selftest_device_certificate(SelfTest *self)
{
    try {
        DevCert cert(self->channel);
        return devcert_verify(&cert);
    } catch (const Error &) {
        return 0;
    }
}

//
// Original 0x2b618: SSD partition hash against DPP item 18 ("Failed to
// validate SSD hash").
//

static uint32_t selftest_ssd_hash(SelfTest *self)
{
    try {
        QcSsd ssd(self->channel);
        uint32_t size;
        std::unique_ptr<unsigned char[]> digest(ssd_hash_partition(&ssd, &size));
        return ssd_compare_hash(&ssd, digest.get(), size);
    } catch (const Error &) {
        return 0;
    }
}

//
// Original 0x2b528: the PVK DPP item must exist ("Unable to get PVK size -
// PVK is missing").
//

static uint32_t selftest_pvk(SelfTest *self)
{
    try {
        dpp_file_size(self->channel, DPP_PVK);
        return 1;
    } catch (const Error &) {
        return 0;
    }
}

//
// Original 0x2be2c: production-done efuse ("Unable to determine efuse
// state").
//

static uint32_t selftest_production_done(SelfTest *self)
{
    try {
        return is_production_done(self->channel);
    } catch (const Error &) {
        return 0;
    }
}

//
// Original 0x2b418: the modem halt_subscription item file must hold a
// nonzero byte ("halt_subscription value failed: %d"; read failures:
// "Unable to read EFS file halt_subscription").
//

static uint32_t selftest_halt_subscription(SelfTest *self)
{
    unsigned char value[12];
    uint32_t size = 1;

    memset(value, 0xcc, sizeof(value));

    try {
        Qc qc(self->channel);
        qc_read_efs_file(&qc, EFS_HALT_SUBSCRIPTION, value, &size);
    } catch (const Error &) {
        return 0;
    }

    return size != 0 && value[0] != 0;
}

//
// Original 0x2c600: run every check in order.
//

static void selftest_run(SelfTest *self, uint8_t *status, uint32_t *valid, const uint8_t *mask)
{
    uint8_t &status0 = status[SELF_TEST_STATUS_BYTE0];
    uint8_t &status1 = status[SELF_TEST_STATUS_BYTE1];

    //
    // A required check fails *valid; an optional one only when the caller
    // asked for it, and otherwise reports success.
    //

    auto required = [&](uint32_t result, uint8_t &byte, uint8_t bit) {
        if (result) {
            byte |= bit;
        } else {
            *valid = 0;
        }
    };

    auto optional = [&](uint32_t result, uint8_t required_bit, uint8_t &byte, uint8_t bit) {
        if (!result && (*mask & required_bit)) {
            *valid = 0;
        } else {
            byte |= bit;
        }
    };

    required(selftest_device_variant(self), status0, SelfTestDeviceVariant);
    required(selftest_mirrorlink(self), status0, SelfTestMirrorLink);
    optional(selftest_rpmb_label_flags(self), SelfTestRequireRpmbLabelFlags, status0, SelfTestRpmbLabelFlags);
    optional(selftest_panel_check(self), SelfTestRequirePanelCheck, status0, SelfTestPanelCheck);

    //
    // "Required UEFI certs are not present."
    //

    optional(selftest_uefi_certs(self), SelfTestRequireUefiCertificates, status0,
             SelfTestUefiCertificates);

    //
    // "HDCP2 data integrity check failed."
    //

    optional(selftest_hdcp2(self, 0), SelfTestRequireHdcp2, status0, SelfTestHdcp2);

    //
    // "OPM data integrity check failed."
    //

    optional(selftest_opm(self), SelfTestRequireOpm, status0, SelfTestOpm);

    //
    // "FSG partition still unchanged since golden copy requested - gc has
    // failed."
    //

    optional(selftest_golden_copy(self), SelfTestRequireGoldenCopy, status1, SelfTestGoldenCopy);

    //
    // "Version item missing from silver copy - silver copy is invalid."
    //

    required(selftest_silver_copy(self), status1, SelfTestSilverCopy);

    //
    // "NPC identifiers are invalid in QC modem!"
    //

    required(selftest_npc(self), status1, SelfTestNpcIdentifiers);

    //
    // "Unable to validate CA PA"
    //

    required(selftest_device_certificate(self), status1, SelfTestCaPa);

    //
    // "Unable to validate SSD hash - SSD has been tampered with?"
    //

    required(selftest_ssd_hash(self), status1, SelfTestSsdHash);

    //
    // "Unable to validate PVK existence - PVK is missing?"
    //

    required(selftest_pvk(self), status1, SelfTestPvk);

    //
    // "Production done EFUSE state is FALSE, FinalConfig not blown."
    //

    required(selftest_production_done(self), status1, SelfTestProductionDone);

    //
    // "halt_subscription value failed."
    //

    required(selftest_halt_subscription(self), status1, SelfTestHaltSubscription);
}

}

using namespace npetsec;

//
// NPETSEC_ValidatePublicSecureData (original 0x1dbc0).  The policy allows
// it in every CAM.  No pointer checks: status needs at least 8 bytes,
// *valid is only ever cleared (the caller presets it) and mask is one
// byte of SelfTestRequired bits.
//

extern "C" NPETSEC_STATUS NPETSEC_ValidatePublicSecureData(uint8_t *status, uint32_t *valid,
                                                           const uint8_t *mask)
{
    return boundary([&]() {
        enter_export("NPETSEC_ValidatePublicSecureData");

        SelfTest self(g_channel);
        selftest_run(&self, status, valid, mask);
    });
}
