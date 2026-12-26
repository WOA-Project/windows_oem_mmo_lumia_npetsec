//
// item_policy.h
//
// Per-item CAM policy tables for boot methods and production data
// (item_policy.cpp).
//

#ifndef NPETSEC_ITEM_POLICY_H
#define NPETSEC_ITEM_POLICY_H

#include "recovery_internal.h"

namespace npetsec {

//
// One row of an original per-item CAM policy table: {reserved, item,
// CAM mask}.  A mask of zero allows every CAM; the table ends with item -1.
//

struct ItemPolicy {
    uint32_t reserved;
    int32_t item;
    uint32_t modes;
};

#define ITEM_POLICY_END (-1)

//
// Original 0x13af4: authorize an item of a numbered family (boot mode,
// production data) against the current CAM; unknown items are denied.
//

void authorize_item(Config *config, const char *family, const ItemPolicy *table, int32_t item);

//
// Original 0x13bf0 ("boot mode", table 0x10085018) and 0x13c40
// ("Production data", table 0x10085078).
//

void authorize_boot_method(Config *config, int32_t mode);
void authorize_production_item(Config *config, int32_t item);

}

#endif
