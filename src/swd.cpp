//
// SWD (software download) service request.
//
// Original object 0x88b4/0x89f0: {LogContext "Swd", borrowed channel}.
//

#include "recovery_internal.h"
#include <stdio.h>
#include <string.h>

namespace npetsec {

enum SwdServiceType : int32_t {
    SwdServiceType0 = 0,
    SwdServiceType1 = 1,
    SwdServiceType2 = 2
};

#define DRIVER_COMMAND_SWD 0x2

struct Swd {
    LogContext log;
    Channel *channel;
    explicit Swd(Channel *transport) : log("Swd"), channel(transport) {}
    ~Swd() {}
};

//
// Original 0x2f36c: the service type DWORD is the first word of an 8-byte
// request whose second word is never written (checked-image 0xCC fill);
// the DWORD reply is returned verbatim.
//
static void swd_request(Swd *self, int32_t service_type, uint32_t *result)
{
    uint32_t request[4];
    uint32_t reply[6];
    memset(request, 0xcc, sizeof(request));
    memset(reply, 0xcc, sizeof(reply));

    switch (service_type) {
    case SwdServiceType0:
    case SwdServiceType1:
    case SwdServiceType2:
        request[0] = static_cast<uint32_t>(service_type);
        break;

    default: {
        char message[100];
        sprintf_s(message, "Unknown ServiceType in SWD (%d)", service_type);
        throw Error(30002, message);
    }
    }

    self->channel->vtable->execute(self->channel, DRIVER_COMMAND_SWD, request, 8, reply, 4);
    *result = reply[0];
}

}

using namespace npetsec;

//
// Original 0x20e79.
//
extern "C" NPETSEC_STATUS NPETSEC_Swd(int32_t service_type, uint32_t *result)
{
    return boundary([&]() {
        LogContext log("SWD");
        enter_export("NPETSEC_Swd");
        Swd context(g_channel);
        swd_request(&context, service_type, result);
    });
}
