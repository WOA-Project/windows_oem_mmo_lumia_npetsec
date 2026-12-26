//
// item_policy.cpp
//
// Per-item CAM authorization for the boot-mode and production-data
// families (original tables 0x10085018 and 0x10085078).
//

#include "item_policy.h"

#include <stdio.h>

namespace npetsec {

//
// CAM masks used by the tables (see authorization.cpp for the modes).
//

#define CAM_MASK_OPEN            0x8u
#define CAM_MASK_SERVICE_OR_OPEN 0xcu

//
// Boot methods; only the secure-watchdog reset is CAM-restricted.
//

static const ItemPolicy boot_mode_policy[] = {
    {0, 0, 0},
    {0, 1, 0},
    {0, 2, 0},
    {0, 3, 0},
    {0, 4, 0},
    {0, 6, 0},
    {0, 5, CAM_MASK_OPEN},
    {0, ITEM_POLICY_END, 0},
};

//
// Production data items HWID .. RECD.
//

static const ItemPolicy production_data_policy[] = {
    {0, 0, CAM_MASK_SERVICE_OR_OPEN},
    {0, 1, CAM_MASK_SERVICE_OR_OPEN},
    {0, 2, CAM_MASK_SERVICE_OR_OPEN},
    {0, 3, CAM_MASK_SERVICE_OR_OPEN},
    {0, 4, CAM_MASK_SERVICE_OR_OPEN},
    {0, 5, CAM_MASK_SERVICE_OR_OPEN},
    {0, 6, CAM_MASK_SERVICE_OR_OPEN},
    {0, 7, CAM_MASK_SERVICE_OR_OPEN},
    {0, ITEM_POLICY_END, 0},
};

//
// authorize_item - authorize a numbered item (original 0x10013af4).
//
// The first row naming the item decides: a zero mask or the current CAM's
// bit allows it, anything else throws Error(20007) naming the CAM.  An
// item without a row is denied (default deny).
//

void authorize_item(Config *config, const char *family, const ItemPolicy *table, int32_t item)
{
    char message[200];

    for (size_t index = 0;; ++index) {
        if (table[index].item == ITEM_POLICY_END) {
            sprintf_s(message, "Unknown %s '%d' denied.", family, item);
            throw Error(20007, message);
        }

        if (table[index].item != item) {
            continue;
        }

        const uint32_t modes = table[index].modes;

        if (modes && !(static_cast<uint32_t>(config->mode) & modes)) {
            const char *mode_name = cam_mode_name(config->mode);

            sprintf_s(message, "%s '%d' denied in CAM %s.", family, item, mode_name);
            throw Error(20007, message);
        }

        return;
    }
}

//
// authorize_boot_method - authorize a boot method (original 0x10013bf0).
//

void authorize_boot_method(Config *config, int32_t mode)
{
    authorize_item(config, "boot mode", boot_mode_policy, mode);
}

//
// authorize_production_item - authorize a production data item (original 0x10013c40).
//

void authorize_production_item(Config *config, int32_t item)
{
    authorize_item(config, "Production data", production_data_policy, item);
}

}
