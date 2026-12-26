//
// ased_internal.h
//
// ASED (authenticated secure enrollment data) import objects and the
// type-specific ASED handlers implemented next to their families.
//

#ifndef NPETSEC_ASED_INTERNAL_H
#define NPETSEC_ASED_INTERNAL_H

#include "recovery_internal.h"
#include "devcert.h"

namespace npetsec {

//
// ASED (authenticated secure enrollment data) message: a 16-byte type
// GUID, the total message length and the driver-encrypted payload.
//

#define ASED_HEADER_SIZE 0x14

//
// Original object 0x34a4/0x3874: {LogContext "Uefi", borrowed channel}.
//

struct Uefi {
    LogContext log;
    Channel *channel;
    explicit Uefi(Channel *transport) : log("Uefi"), channel(transport) {}
};

void uefi_process_ased(Uefi *uefi, const void *data, uint32_t length);
uint32_t uefi_validate_production_certs(Uefi *uefi);

//
// Original object 0x79b8/0x7c08: {LogContext "Ased", borrowed channel}.
//

struct Ased {
    LogContext log;
    Channel *channel;
    explicit Ased(Channel *transport) : log("Ased"), channel(transport) {}
};

//
// Integrity checks of the provisioned ASED data (ased.cpp); each returns
// 1 when valid.
//

uint32_t ased_validate_mirrorlink(Ased *self);
uint32_t ased_validate_hdcp2(Ased *self, uint32_t required);
uint32_t ased_validate_opm(Ased *self, uint32_t required);

//
// Type-specific ASED imports implemented next to their families.
//

void simlock_store_ased(Channel *channel, const unsigned char *payload, uint32_t length,
                        const void *lock_data, uint32_t lock_length);
void superdongle_store_ased(Channel *channel, const void *payload, uint32_t length);
void devcert_store_ased(DevCert *cert, const void *payload, uint32_t length);

}

#endif
