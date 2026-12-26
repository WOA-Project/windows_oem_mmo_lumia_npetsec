//
// Certificate import routines.
//
// Original object 0x7120/0x7b78: {LogContext "Cert", borrowed channel}.
// Hardware (HWC) and customer (CCC) certificates are stored verbatim in
// their DPP items through the raw replace slot; the export authorization is
// the only policy and no provisioning bit is changed afterwards.
//

#include "dpp_internal.h"
#include <string.h>

namespace npetsec {

#define HWC_CERTIFICATE_PATH "\\MMO\\certs\\hwc"
#define CCC_CERTIFICATE_PATH "\\MMO\\certs\\ccc"

struct Cert {
    LogContext log;
    Channel *channel;
    explicit Cert(Channel *transport) : log("Cert"), channel(transport) {}
    ~Cert() {}
};

//
// Original 0x10374 (HWC) and 0x10410 (CCC).
//
static void import_certificate(Cert *self, const char *path, const void *certificate,
                               uint32_t length)
{
    LogContext dpp("Dpp");
    dpp_write(self->channel, path, certificate, length, DppWriteReplace);
}

}

using namespace npetsec;

//
// Original 0x196b8.
//
extern "C" NPETSEC_STATUS NPETSEC_ImportCcCertificate(const void *certificate, uint32_t length)
{
    return boundary([&]() {
        enter_export("NPETSEC_ImportCcCertificate");

        if (!certificate) {
            throw Error(30002, "cert is null.");
        }

        Cert context(g_channel);
        import_certificate(&context, CCC_CERTIFICATE_PATH, certificate, length);
    });
}

//
// Original 0x197bc.
//
extern "C" NPETSEC_STATUS NPETSEC_ImportHwCertificate(const void *certificate, uint32_t length)
{
    return boundary([&]() {
        enter_export("NPETSEC_ImportHwCertificate");

        if (!certificate) {
            throw Error(30002, "cert is null.");
        }

        Cert context(g_channel);
        import_certificate(&context, HWC_CERTIFICATE_PATH, certificate, length);
    });
}
