//
// Label software and MDCL version stamps kept in DPP.
//
// The "first" version items are written only while absent: the original
// probes each with the DPP size method inside try/catch(...) and treats any
// failure as "absent".  The MDCL "re" items are rewritten every time.
//

#include "dpp_internal.h"
#include "lifecycle_internal.h"
#include <stdio.h>
#include <string.h>

namespace npetsec {

#define DPP_PANEL_VERSION "\\MMO\\Label\\panel.ver"
#define DPP_LABEL_VERSION "\\MMO\\Label\\label.ver"
#define DPP_PANEL_MDCL_VERSION "\\MMO\\Label\\panelmdcl.ver"
#define DPP_LABEL_MDCL_VERSION "\\MMO\\Label\\labelmdcl.ver"
#define DPP_REPANEL_MDCL_VERSION "\\MMO\\Label\\repanelmdcl.ver"
#define DPP_RELABEL_MDCL_VERSION "\\MMO\\Label\\relabelmdcl.ver"

#define LABEL_SW_VERSION_SIZE 0x10
#define MDCL_VERSION_MAX_LENGTH 0x400

static bool dpp_item_present(Channel *channel, const char *path)
{
    try {
        dpp_file_size(channel, path);
        return true;

    } catch (...) {
        return false;
    }
}

}

using namespace npetsec;

//
// Original 0x1e1d8.  Both 16-byte versions are optional.
//
extern "C" NPETSEC_STATUS NPETSEC_StampLabelSwVersion(const void *panel_version,
                                                      const void *label_version)
{
    return boundary([&]() {
        enter_export("NPETSEC_StampLabelSwVersion");

        LogContext log("Dpp");
        Channel *channel = g_channel;
        const bool panel_present = dpp_item_present(channel, DPP_PANEL_VERSION);
        const bool label_present = dpp_item_present(channel, DPP_LABEL_VERSION);

        if (panel_version && !panel_present) {
            dpp_write(channel, DPP_PANEL_VERSION, panel_version, LABEL_SW_VERSION_SIZE,
                      DppWriteReplace);
        }

        if (label_version && !label_present) {
            dpp_write(channel, DPP_LABEL_VERSION, label_version, LABEL_SW_VERSION_SIZE,
                      DppWriteReplace);
        }
    });
}

//
// Original 0x1dedc.  Strings are stored without their terminator.
//
extern "C" NPETSEC_STATUS NPETSEC_StampMdclVersion(const char *panel_version,
                                                   const char *label_version)
{
    return boundary([&]() {
        enter_export("NPETSEC_StampMdclVersion");

        LogContext log("Dpp");
        Channel *channel = g_channel;
        char message[100];

        if (panel_version && strlen(panel_version) > MDCL_VERSION_MAX_LENGTH) {
            sprintf_s(message, "The MDCL panel version string is too long ( > %d).",
                      MDCL_VERSION_MAX_LENGTH);
            throw Error(30002, message);
        }

        if (label_version && strlen(label_version) > MDCL_VERSION_MAX_LENGTH) {
            sprintf_s(message, "The MDCL label version string is too long ( > %d).",
                      MDCL_VERSION_MAX_LENGTH);
            throw Error(30002, message);
        }

        const bool panel_present = dpp_item_present(channel, DPP_PANEL_MDCL_VERSION);
        const bool label_present = dpp_item_present(channel, DPP_LABEL_MDCL_VERSION);

        if (panel_version && !panel_present) {
            dpp_write(channel, DPP_PANEL_MDCL_VERSION, panel_version,
                      static_cast<uint32_t>(strlen(panel_version)), DppWriteReplace);
        }

        if (panel_version) {
            dpp_write(channel, DPP_REPANEL_MDCL_VERSION, panel_version,
                      static_cast<uint32_t>(strlen(panel_version)), DppWriteReplace);
        }

        if (label_version && !label_present) {
            dpp_write(channel, DPP_LABEL_MDCL_VERSION, label_version,
                      static_cast<uint32_t>(strlen(label_version)), DppWriteReplace);
        }

        if (label_version) {
            dpp_write(channel, DPP_RELABEL_MDCL_VERSION, label_version,
                      static_cast<uint32_t>(strlen(label_version)), DppWriteReplace);
        }
    });
}
