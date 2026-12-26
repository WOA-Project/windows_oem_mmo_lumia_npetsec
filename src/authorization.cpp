//
// authorization.cpp
//
// Configuration access mode (CAM) authorization: the ordered, default-deny
// table that decides which exports may run in which CAM.
//

#include "recovery_internal.h"
#include "sec_constants.h"

#include <stdio.h>
#include <string.h>

namespace npetsec {

//
// One row of the original policy table (PE RVA 0x850e8). A modes value of
// zero means "allowed in every CAM"; otherwise it is a CamMode bit mask.
//

struct Policy {
    const char *operation;
    uint32_t modes;
};

static const Policy policies[] = {
#include "authorization_policy.inc"
};

//
// cam_mode_name - CAM to display name (original 0x10013eb0).
//
// Returns a static string. Throws Error(30002) for a value that is not one
// of the defined modes.
//

const char *cam_mode_name(int32_t mode)
{
    switch (mode) {
    case CamRestricted:
        return "Restricted";

    case CamSwUpdate:
        return "SwUpdate";

    case CamDiagnostics:
        return "Diagnostics";

    case CamService:
        return "Service";

    case CamOpen:
        return "Open";

    case CamFieldMedic:
        return "FieldMedic";

    default:
        char text[80];

        sprintf_s(text, sizeof(text), "Illegal CAM encountered: %d", mode);
        throw Error(30002, text);
    }
}

//
// authorize_export - authorize an export in the current CAM (original 0x10013c68).
//
// Walks the policy table in order and uses the first row whose operation
// name matches export_name. Returns if that row allows every mode or the
// current mode's bit; otherwise throws Error(20007) naming the CAM. An
// export without a row is denied as an unknown operation (default deny).
//

void authorize_export(Config *config, const char *export_name)
{
    for (size_t i = 0; i != sizeof(policies) / sizeof(*policies); ++i) {
        if (strcmp(policies[i].operation, export_name)) {
            continue;
        }

        if (!policies[i].modes || (static_cast<uint32_t>(config->mode) & policies[i].modes)) {
            return;
        }

        const char *modeName = cam_mode_name(config->mode);

        throw Error(20007,
                    (std::string("Operation '") + export_name + "' denied in CAM " + modeName + ".").c_str());
    }

    throw Error(20007, (std::string("Unknown operation '") + export_name + "' denied.").c_str());
}

} // namespace npetsec
