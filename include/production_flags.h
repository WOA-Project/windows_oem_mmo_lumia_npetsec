//
// production_flags.h
//
// UEFI-backed permanent storage items and the persistent feature bits
// (production_flags.cpp).
//

#ifndef NPETSEC_PRODUCTION_FLAGS_H
#define NPETSEC_PRODUCTION_FLAGS_H

#include "recovery_internal.h"

namespace npetsec {

//
// Original 0x6cf4/0x6d30: {LogContext "Perm", borrowed channel}.
//

struct PermanentContext {
    LogContext log;
    Channel *channel;

    explicit PermanentContext(Channel *transport) : log("Perm"), channel(transport) {}
    ~PermanentContext() {}
};

//
// Permanent items 0..8 (original 0x23d9c size / 0x23fe8 read / 0x23e00
// write).  Item 8 holds the eight feature-flag bytes.
//

uint32_t permanent_item_size(int32_t item);
void read_permanent_item(Channel *channel, int32_t item, void *data, uint32_t *bytes);
void write_permanent_item(Channel *channel, int32_t item, const void *data, uint32_t bytes);

void read_feature_mask(Channel *, void *);
void set_feature_bit(Channel *, uint32_t);

}

#endif
