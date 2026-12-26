//
// dpp_internal.h
//
// Raw DPP (device provisioning partition) write and delete methods
// (dpp.cpp).
//

#ifndef NPETSEC_DPP_INTERNAL_H
#define NPETSEC_DPP_INTERNAL_H

#include "recovery_internal.h"

namespace npetsec {

//
// Raw DPP (device provisioning partition) object methods.
// Original object: 12 bytes {vtable 0x100722e4, LogContext "Dpp", channel}.
// These are the virtual write/append/delete slots; they perform no item
// policy checks (callers authorize first).
//

enum DppWriteMode : uint32_t {
    DppWriteReplace = 1,
    DppWriteAppend = 2
};

void dpp_write(Channel *channel, const char *path, const void *data, uint32_t length,
               DppWriteMode mode);
void dpp_delete(Channel *channel, const char *path);

}

#endif
