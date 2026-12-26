//
// Security mode exports.
//
// The security mode is the CAM (config access mode) state held by the
// secured Config member.  NPETSEC_SetSecurityMode maps the public mode
// number onto the CAM bit the change() method expects.
//

#include "secured_state.h"
#include "sec_constants.h"
#include <stdio.h>

using namespace npetsec;

//
// Public security modes accepted by NPETSEC_SetSecurityMode (mode 4 is
// not accepted).
//
enum SecurityMode : int32_t {
    SecurityMode0 = 0,
    SecurityMode1 = 1,
    SecurityMode2 = 2,
    SecurityMode3 = 3,
    SecurityMode5 = 5
};

//
// Original 0x19a99.  When read_security_level reports the device-side override
// the mode is reported as 1 without consulting CAM.
//
extern "C" NPETSEC_STATUS NPETSEC_GetSecurityMode(uint32_t *mode)
{
    return boundary([&]() {
        enter_export("NPETSEC_GetSecurityMode");

        if (!mode)
            throw Error(30002, "mode is null.");

        ConfigContext context(g_channel);

        if (read_security_level(context.channel)) {
            *mode = 1;

        } else {

            //
            // Requires the genuine secured member, never a base-only
            // Config substitute.
            //
            SecureState *state = secured_config_state(g_config);
            if (!state)
                throw Error(10001, "QcMode instance from CAM is null!");

            *mode = state->current();
        }
    });
}

//
// Original 0x19bf1.
//
extern "C" NPETSEC_STATUS NPETSEC_SetSecurityMode(int32_t mode)
{
    return boundary([&]() {
        enter_export("NPETSEC_SetSecurityMode");

        int32_t cam;

        switch (mode) {
        case SecurityMode0: cam = CamSwUpdate; break;
        case SecurityMode1: cam = CamRestricted; break;
        case SecurityMode2: cam = CamOpen; break;
        case SecurityMode3: cam = CamService; break;
        case SecurityMode5: cam = CamFieldMedic; break;

        default:
            char text[100];
            sprintf_s(text, "Invalid security mode (%d) specified", mode);
            throw Error(30002, text);
        }

        Config *config = g_config;
        config->vtable->change(config, cam, 0);
    });
}
