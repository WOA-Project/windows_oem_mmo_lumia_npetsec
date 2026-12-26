//
// RDC (research-and-development certificate) controls.
//
// Original object 0x70d8/0x7b5c: {vtable 0x10072360, LogContext "Rdc",
// borrowed channel}.  None of these routines owns the transport.
//

#include "dpp_internal.h"
#include "lifecycle_internal.h"
#include <memory>
#include <stdio.h>
#include <string.h>

namespace npetsec {

enum RdcCommand : uint32_t {
    RdcCommandImported = 0x12,
    RdcCommandPhoneStatus = 0x13,
    RdcCommandDebugInfo = 0x14,
    RdcCommandDeactivate = 0x47
};

#define RDC_CERTIFICATE_PATH "\\MMO\\certs\\rdc"

struct Rdc {
    LogContext log;
    Channel *channel;
    explicit Rdc(Channel *transport) : log("Rdc"), channel(transport) {}
    ~Rdc() {}
};

//
// Original 0x29cd8: replace the RDC DPP item (raw DPP write, no item
// policy) and tell the driver with command 0x12 (no data).
//
static void rdc_replace(Rdc *self, const void *certificate, uint32_t length)
{
    dpp_write(self->channel, RDC_CERTIFICATE_PATH, certificate, length, DppWriteReplace);
    self->channel->vtable->execute(self->channel, RdcCommandImported, 0, 0, 0, 0);
}

//
// Original 0x2a0b8: the current RDC item is read whole first (and
// discarded), so the import fails while no RDC is provisioned.
//
static void rdc_import(Rdc *self, const void *certificate, uint32_t length)
{
    const uint32_t current_length = dpp_file_size(self->channel, RDC_CERTIFICATE_PATH);
    std::unique_ptr<unsigned char[]> current(new unsigned char[current_length]);

    dpp_read_file(self->channel, RDC_CERTIFICATE_PATH, 0, current.get(), current_length);
    rdc_replace(self, certificate, length);
}

//
// Original 0x2a060: command 0x47 without request or reply data.
//
static void rdc_deactivate(Rdc *self)
{
    self->channel->vtable->execute(self->channel, RdcCommandDeactivate, 0, 0, 0, 0);
}

//
// Original 0x29de4: deletes the RDC certificate through the raw DPP
// delete slot; the export's own CAM authorization is the only policy.
//
static void rdc_delete(Rdc *self)
{
    LogContext dpp("Dpp");
    dpp_delete(self->channel, RDC_CERTIFICATE_PATH);
}

//
// Original 0x29f9c: one reply byte from command 0x13.  The byte comes
// from a checked-image stack slot, so an untouched reply yields 0xCC.
//
static void rdc_is_rd_phone(Rdc *self, uint8_t *is_rd_phone)
{
    uint8_t reply[52];
    memset(reply, 0xcc, sizeof(reply));

    self->channel->vtable->execute(self->channel, RdcCommandPhoneStatus, 0, 0, reply, 1);
    *is_rd_phone = reply[0];
}

//
// Original 0x29e80: selector 0..2 is validated before the command and
// sent as a DWORD; the DWORD reply is published unchanged.
//
static void rdc_get_debug_info(Rdc *self, int32_t selection, uint32_t *debug_info)
{
    uint32_t request[3];
    uint32_t reply[6];
    memset(request, 0xcc, sizeof(request));
    memset(reply, 0xcc, sizeof(reply));

    switch (selection) {
    case 0:
    case 1:
    case 2:
        request[0] = static_cast<uint32_t>(selection);
        break;

    default: {
        char message[100];
        sprintf_s(message, "Unsupported RDC info selection: %d", selection);
        throw Error(30002, message);
    }
    }

    self->channel->vtable->execute(self->channel, RdcCommandDebugInfo, request, 4, reply, 4);
    *debug_info = reply[0];
}

}

using namespace npetsec;

//
// Original 0x198c0.
//
extern "C" NPETSEC_STATUS NPETSEC_DeactivateRdCertificate(void)
{
    return boundary([&]() {
        enter_export("NPETSEC_DeactivateRdCertificate");

        Rdc context(g_channel);
        rdc_deactivate(&context);
    });
}

//
// Original 0x195e4.
//
extern "C" NPETSEC_STATUS NPETSEC_DeleteRdCertificate(void)
{
    return boundary([&]() {
        enter_export("NPETSEC_DeleteRdCertificate");

        Rdc context(g_channel);
        rdc_delete(&context);
    });
}

//
// Original 0x194e4.
//
extern "C" NPETSEC_STATUS NPETSEC_RdcPhoneReq(uint8_t *is_rd_phone)
{
    return boundary([&]() {
        enter_export("NPETSEC_RdcPhoneReq");

        if (!is_rd_phone) {
            throw Error(30002, "isRdPhone is null.");
        }

        Rdc context(g_channel);
        rdc_is_rd_phone(&context, is_rd_phone);
    });
}

//
// Original 0x193e0.
//
extern "C" NPETSEC_STATUS NPETSEC_RdcDebugInfoGet(int32_t selection, uint32_t *debug_info)
{
    return boundary([&]() {
        enter_export("NPETSEC_RdcDebugInfoGet");

        if (!debug_info) {
            throw Error(30002, "debugInfo is null.");
        }

        Rdc context(g_channel);
        rdc_get_debug_info(&context, selection, debug_info);
    });
}

//
// NPETSEC_ImportRdCertificate (original 0x19994).
//

extern "C" NPETSEC_STATUS NPETSEC_ImportRdCertificate(const void *certificate, uint32_t length)
{
    return boundary([&]() {
        enter_export("NPETSEC_ImportRdCertificate");

        if (!certificate) {
            throw Error(30002, "cert is null.");
        }

        Rdc context(g_channel);
        rdc_import(&context, certificate, length);
    });
}
