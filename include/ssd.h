//
// ssd.h
//
// SSD key-store provisioning (ssd.cpp) and the SSD partition hash and
// header (qc_ssd.cpp).
//

#ifndef NPETSEC_SSD_H
#define NPETSEC_SSD_H

#include "recovery_internal.h"
#include <windows.h>

namespace npetsec {

struct BinaryPartitionDecryptTable;

//
// SSD key-store provisioning through BinaryPartitionDecrypt.dll (ssd.cpp).
//
// Original object 0x3544/0x3d3fc: {LogContext "SSD", HMODULE, function
// table}.
//

struct Ssd {
    LogContext log;
    HMODULE module;
    BinaryPartitionDecryptTable *table;
    Ssd() : log("SSD"), module(0), table(0) {}
    ~Ssd();
};

void ssd_provision_key_store(Ssd *self, const void *key_store, uint32_t length);

//
// SSD partition hash and header (qc_ssd.cpp).
//
// Original object 0x34e0/0x3818: {LogContext "Partition", LogContext
// "QcSsd", borrowed channel}.
//

struct QcSsd {
    LogContext partition;
    LogContext log;
    Channel *channel;
    explicit QcSsd(Channel *transport) : partition("Partition"), log("QcSsd"), channel(transport) {}
};

unsigned char *ssd_hash_partition(QcSsd *ssd, uint32_t *size);
void ssd_store_hash(QcSsd *ssd, const unsigned char *digest, uint32_t size);
void ssd_send_header(QcSsd *ssd);
uint32_t ssd_compare_hash(QcSsd *ssd, const unsigned char *digest, uint32_t size);

}

#endif
