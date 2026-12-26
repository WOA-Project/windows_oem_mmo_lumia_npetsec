//
// SSD key-store provisioning through BinaryPartitionDecrypt.dll.
//
// Original object 0x3544/0x3d3fc: {LogContext "SSD", HMODULE, function
// table}.  The 16-byte heap table holds Init, DeInit, ProvisionKeyStore and
// DecryptData in that order.  Destruction always calls DeInit once a table
// exists, including after a failed Init or missing exports (original quirk).
//

#include "platform_api.h"
#include "ssd.h"
#include <stdio.h>

namespace npetsec {

typedef int (*BinaryPartitionDecryptInit)(void);
typedef int (*BinaryPartitionDecryptDeInit)(void);
typedef int (*BinaryPartitionDecryptProvisionKeyStore)(const void *, uint32_t);
typedef int (*BinaryPartitionDecryptDecryptData)(void);

struct BinaryPartitionDecryptTable {
    BinaryPartitionDecryptInit init;
    BinaryPartitionDecryptDeInit deinit;
    BinaryPartitionDecryptProvisionKeyStore provision_key_store;
    BinaryPartitionDecryptDecryptData decrypt_data;
};

//
// Original 0x3d06c: DeInit, free the table and unload.
//
static void ssd_unload(Ssd *self)
{
    if (self->module) {
        self->table->deinit();
        delete self->table;
        self->table = 0;
        platform_api.free_library(self->module);
        self->module = 0;
    }
}

Ssd::~Ssd()
{
    ssd_unload(this);
}

//
// Original 0x3d0f0: loads from C:\ first and X:\ second, resolves all four
// exports and calls Init once per object.
//
static void ssd_load(Ssd *self)
{
    if (self->module) {
        return;
    }

    self->module = platform_api.load_library(
        L"c:\\windows\\system32\\BinaryPartitionDecrypt.dll", 0, 0);

    if (!self->module) {
        self->module = platform_api.load_library(
            L"x:\\windows\\system32\\BinaryPartitionDecrypt.dll", 0, 0);

        if (!self->module) {
            throw Error(10001, "Unable to load BinaryPartitionDecrypt.dll.");
        }
    }

    self->table = new BinaryPartitionDecryptTable;
    self->table->init = reinterpret_cast<BinaryPartitionDecryptInit>(
        platform_api.get_proc_address(self->module, "BinaryPartitionDecrypt_Init"));
    self->table->deinit = reinterpret_cast<BinaryPartitionDecryptDeInit>(
        platform_api.get_proc_address(self->module, "BinaryPartitionDecrypt_DeInit"));
    self->table->provision_key_store = reinterpret_cast<BinaryPartitionDecryptProvisionKeyStore>(
        platform_api.get_proc_address(self->module, "BinaryPartitionDecrypt_ProvisionKeyStore"));
    self->table->decrypt_data = reinterpret_cast<BinaryPartitionDecryptDecryptData>(
        platform_api.get_proc_address(self->module, "BinaryPartitionDecrypt_DecryptData"));

    if (!self->table->init || !self->table->deinit || !self->table->provision_key_store ||
        !self->table->decrypt_data) {
        throw Error(10001, "Not all required symbols present in BinaryPartitionDecrypt.DLL.");
    }

    if (self->table->init() != 0) {
        throw Error(10001, "Initializing BinaryPartitionDecrypt.dll failed.");
    }
}

//
// Original 0x3d370.
//
void ssd_provision_key_store(Ssd *self, const void *key_store, uint32_t length)
{
    ssd_load(self);

    if (self->table->provision_key_store(key_store, length) != 0) {
        throw Error(20001, "Failed to provision SSD keystore.");
    }
}

}

using namespace npetsec;

//
// Original 0x2114c.
//
extern "C" NPETSEC_STATUS NPETSEC_QcProvisionSsdKeyStore(const void *key_store, uint32_t length)
{
    return boundary([&]() {
        enter_export("NPETSEC_QcProvisionSsdKeyStore");

        Ssd context;
        ssd_provision_key_store(&context, key_store, length);
    });
}
