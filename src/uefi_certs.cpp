//
// UEFI secure-boot certificates delivered as an ASED message.
//
// The driver decrypts the message (command 0x35) into a 0x1c-byte header
// and a sequence of sub blocks {DWORD mode/type, DWORD size, data}.  The
// blocks are validated in a first pass and provisioned in a second one:
//
//   production data - every PK/KEK/DB/DBX block is stored in the DPP and
//                     copied to the EFI system partition;
//   R&D data        - only DB/DBX blocks are accepted; they are written to
//                     the UEFI variables directly and counted in permanent
//                     item 2.
//

#include "ased_internal.h"
#include "dpp_internal.h"
#include "lifecycle_internal.h"
#include "platform_api.h"
#include "production_flags.h"
#include <stdio.h>
#include <string.h>
#include <memory>
#include <vector>

namespace npetsec {

#define UEFI_COMMAND_DECRYPT 0x35
#define UEFI_COMMAND_SET_VARIABLE 0x29
#define DRIVER_COMMAND_SECFEA 0x33

#define UEFI_DATA_HEADER_SIZE 0x1c
#define UEFI_DATA_RD_FLAG 0x14
#define UEFI_DATA_BLOCK_COUNT 0x18
#define UEFI_BLOCK_HEADER_SIZE 8

enum UefiCertMode : uint32_t {
    UefiCertModeProduction = 0,
    UefiCertModeRd = 1
};

enum UefiCertType : uint32_t {
    UefiCertPk = 0,
    UefiCertKek = 1,
    UefiCertDb = 2,
    UefiCertDbx = 3
};

//
// Sub-block presence mask bit: 1 << (mode * 4 + type).  Production data
// must carry all four production and/or all four R&D certificates; R&D data
// must carry DB and DBX of either mode.
//

#define UEFI_CERTS_PRODUCTION 0x0f
#define UEFI_CERTS_RD 0xf0
#define UEFI_CERTS_DB_DBX_PRODUCTION 0x0c
#define UEFI_CERTS_DB_DBX_RD 0xc0

#define PERMANENT_ITEM_UEFI_COUNTERS 2

//
// EFI_IMAGE_SECURITY_DATABASE_GUID (original data 0x100731f4).
//

static const GUID EFI_IMAGE_SECURITY_DATABASE =
    {0xd719b2cb, 0x3d3a, 0x4596, {0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f}};

//
// NV | BS | RT | TIME_BASED_AUTHENTICATED_WRITE_ACCESS.
//

#define UEFI_VARIABLE_ATTRIBUTES 0x27

//
// SET_VARIABLE request: 40 UTF-16 name characters, vendor GUID at 0x50,
// data size at 0x60, attributes at 0x64 and data at 0x68.
//

#define UEFI_VARIABLE_NAME_CHARACTERS 0x28
#define UEFI_VARIABLE_GUID 0x50
#define UEFI_VARIABLE_SIZE 0x60
#define UEFI_VARIABLE_ATTRIBUTE 0x64
#define UEFI_VARIABLE_DATA 0x68
#define UEFI_VARIABLE_SLACK 3

static uint32_t dword_at(const unsigned char *data, uint32_t offset)
{
    uint32_t value;
    memcpy(&value, data + offset, sizeof(value));
    return value;
}

//
// Original 0x1000af74 / 0x1000afa0: production blocks are DWORD aligned,
// R&D blocks 16-byte aligned.
//
static uint32_t align_block(uint32_t length, bool rd)
{
    return rd ? (length + 0xf) & ~0xfu : (length + 3) & ~3u;
}

//
// Original 0x2fd40: write the R&D db or dbx variable through the driver.
// The name slack after the terminator is transmitted as allocated.
//
static void uefi_write_rnd_variable(Uefi *uefi, bool dbx, const void *data, uint32_t length)
{
    const uint32_t request_size = length + UEFI_VARIABLE_DATA + UEFI_VARIABLE_SLACK;
    std::unique_ptr<unsigned char[]> request(new unsigned char[request_size]);
    wcscpy_s(reinterpret_cast<wchar_t *>(request.get()), UEFI_VARIABLE_NAME_CHARACTERS,
             dbx ? L"dbx" : L"db");
    memcpy(request.get() + UEFI_VARIABLE_GUID, &EFI_IMAGE_SECURITY_DATABASE, sizeof(GUID));
    const uint32_t attributes = UEFI_VARIABLE_ATTRIBUTES;
    memcpy(request.get() + UEFI_VARIABLE_ATTRIBUTE, &attributes, sizeof(attributes));
    memcpy(request.get() + UEFI_VARIABLE_SIZE, &length, sizeof(length));
    memcpy_s(request.get() + UEFI_VARIABLE_DATA, length, data, length);
    uefi->channel->vtable->execute(uefi->channel, UEFI_COMMAND_SET_VARIABLE, request.get(),
                                   request_size, 0, 0);
}

//
// Original 0x2f8c8: new[] path of a production certificate, either its DPP
// item or its copy on the EFI system partition (whose directories are
// created first, ignoring failures).
//
static char *uefi_certificate_path(Uefi *, uint32_t mode, uint32_t type, bool efi)
{
    static const char *const production_names[] = {
        "MMO_UefiCert_Prod_PK.bin", "MMO_UefiCert_Prod_KEK.bin",
        "MMO_UefiCert_Prod_DB.bin", "MMO_UefiCert_Prod_DBX.bin"
    };
    static const char *const rd_names[] = {
        "MMO_UefiCert_RnD_PK.bin", "MMO_UefiCert_RnD_KEK.bin",
        "MMO_UefiCert_RnD_DB.bin", "MMO_UefiCert_RnD_DBX.bin"
    };

    if (type > UefiCertDbx) {
        char message[100];
        sprintf_s(message, "Unsupported production ased uefi certificate encountered: %d",
                  static_cast<int32_t>(type));
        throw Error(10001, message);
    }

    const char *name = mode == UefiCertModeProduction ? production_names[type] : rd_names[type];
    const char *directory;

    if (!efi) {
        directory = mode == UefiCertModeProduction ? "\\MMO\\UefiCerts\\Prod\\"
                                                   : "\\MMO\\UefiCerts\\RnD\\";
    } else {
        directory = "C:\\efiesp\\MMO\\Security\\";
        platform_api.create_directory("C:\\efiesp\\MMO", 0);
        platform_api.create_directory("C:\\efiesp\\MMO\\Security", 0);
    }

    const size_t size = strlen(directory) + strlen(name) + 1;
    char *path = new char[size];
    sprintf_s(path, size, "%s%s", directory, name);
    return path;
}

//
// Original 0x2f4ac: provision one certificate block.
//
static void uefi_provision_certificate(Uefi *uefi, uint32_t mode, uint32_t type, const void *data, uint32_t length,
                                       bool rd)
{
    char message[100];

    if (!rd) {
        std::vector<std::unique_ptr<char[]>> paths;
        paths.emplace_back(uefi_certificate_path(uefi, mode, type, false));

        //
        // "Writing DPP file: '%s'"
        //

        dpp_write(uefi->channel, paths.back().get(), data, length, DppWriteReplace);
        paths.emplace_back(uefi_certificate_path(uefi, mode, type, true));

        //
        // "Writing EFI file: '%s'"
        //

        HANDLE file = platform_api.create_file_a(paths.back().get(), GENERIC_WRITE, 0, 0, CREATE_ALWAYS,
                                                 FILE_ATTRIBUTE_NORMAL, 0);

        if (file == INVALID_HANDLE_VALUE) {
            sprintf_s(message, "Unable to create EFI file: %d", platform_api.last_error());
            throw Error(20001, message);
        }

        DWORD written;

        if (!platform_api.write_file(file, data, length, &written, 0)) {
            platform_api.close(file);
            sprintf_s(message, "Unable to write EFI file: %d", platform_api.last_error());
            throw Error(20001, message);
        }

        platform_api.close(file);

        if (written != length) {
            throw Error(20001, "Unable to write EFI file, write size mismatch");
        }

        return;
    }

    PermanentContext permanent(uefi->channel);
    const uint32_t counters_size = permanent_item_size(PERMANENT_ITEM_UEFI_COUNTERS);

    if (counters_size < 2) {
        throw Error(10001, "Invalid size of permanent uefi counter array.");
    }

    if (mode > UefiCertModeRd) {
        sprintf_s(message, "Invalid UEFI cert mode encountered: %d", static_cast<int32_t>(mode));
        throw Error(30002, message);
    }

    unsigned char counters[12];
    uint32_t bytes = 2;
    read_permanent_item(permanent.channel, PERMANENT_ITEM_UEFI_COUNTERS, counters, &bytes);

    //
    // A non-zero counter only logs "Warning! This certificate has been
    // provisioned already before: %d"; then "Provisioning RD certs
    // directly."
    //

    if (type == UefiCertDb) {
        uefi_write_rnd_variable(uefi, false, data, length);
    } else if (type == UefiCertDbx) {
        uefi_write_rnd_variable(uefi, true, data, length);
    } else {
        sprintf_s(message, "Unsupported RD ased uefi certificate encountered: %d",
                  static_cast<int32_t>(type));
        throw Error(10001, message);
    }

    ++counters[mode];
    write_permanent_item(permanent.channel, PERMANENT_ITEM_UEFI_COUNTERS, counters, bytes);
}

//
// Original 0x2fadc: walk the sub blocks, optionally provisioning each, and
// check the resulting certificate set.  Block sizes are aligned without a
// bound check against the remaining length (original).
//
static void uefi_process_blocks(Uefi *uefi, const unsigned char *data, uint32_t remaining, uint32_t count,
                                bool rd, bool provision)
{
    char message[100];
    uint32_t present = 0;

    for (uint32_t block = 0; block < count; ++block) {

        //
        // "Processing sub data block #%d..."
        //

        if (remaining < UEFI_BLOCK_HEADER_SIZE) {
            throw Error(30002, "Production UEFI data too short.");
        }

        uint32_t header[2];
        memcpy_s(header, sizeof(header), data, sizeof(header));
        remaining -= UEFI_BLOCK_HEADER_SIZE;
        data += UEFI_BLOCK_HEADER_SIZE;
        const uint32_t mode = (header[0] >> 16) & 0xff;
        const uint32_t type = header[0] & 0xff;
        const uint32_t length = header[1];

        if (mode > UefiCertModeRd || type > UefiCertDbx) {
            sprintf_s(message, "Production UEFI data sub block type/mode invalid (%d/%d).",
                      static_cast<int32_t>(type), static_cast<int32_t>(mode));
            throw Error(30002, message);
        }

        //
        // "Sub block mode: %s type: %s size: %d"
        //

        present |= 1u << (mode * 4 + type);

        if (remaining < length) {
            throw Error(30002, "Production UEFI data too short.");
        }

        if (provision) {
            uefi_provision_certificate(uefi, mode, type, data, length, rd);
        }

        remaining -= align_block(length, rd);
        data += align_block(length, rd);
    }

    const bool valid = !rd ? present == UEFI_CERTS_PRODUCTION || present == UEFI_CERTS_RD ||
                                 present == (UEFI_CERTS_PRODUCTION | UEFI_CERTS_RD)
                           : present == (UEFI_CERTS_DB_DBX_PRODUCTION | UEFI_CERTS_DB_DBX_RD) ||
                                 present == UEFI_CERTS_DB_DBX_PRODUCTION ||
                                 present == UEFI_CERTS_DB_DBX_RD;

    if (!valid) {
        sprintf_s(message, "Invalid certificates in UEFI data (contains %2.2x)", present);
        throw Error(30002, message);
    }
}

//
// Original 0x30b88: decrypt the whole ASED message (command 0x35, request
// {length, length, message}, reply {length, data}) and run the validation
// and provisioning passes.  The last three request bytes are transmitted
// as allocated.
//
void uefi_process_ased(Uefi *uefi, const void *data, uint32_t length)
{
    const uint32_t request_size = length + 0xb;
    const uint32_t reply_size = length + 7;
    std::unique_ptr<unsigned char[]> request(new unsigned char[request_size]);
    std::unique_ptr<unsigned char[]> reply(new unsigned char[reply_size]);
    memcpy(request.get(), &length, sizeof(length));
    memcpy(request.get() + 4, &length, sizeof(length));
    memcpy_s(request.get() + 8, length, data, length);

    //
    // "Verifying and decrypting ased..."
    //

    uefi->channel->vtable->execute(uefi->channel, UEFI_COMMAND_DECRYPT, request.get(), request_size,
                                   reply.get(), reply_size);
    uint32_t remaining = dword_at(reply.get(), 0);

    if (remaining < UEFI_DATA_HEADER_SIZE) {
        throw Error(30002, "Production UEFI data too short.");
    }

    const unsigned char *header = reply.get() + 4;
    const unsigned char *blocks = header + UEFI_DATA_HEADER_SIZE;
    remaining -= UEFI_DATA_HEADER_SIZE;
    const bool rd = dword_at(header, UEFI_DATA_RD_FLAG) != 0;
    const uint32_t count = dword_at(header, UEFI_DATA_BLOCK_COUNT);
    uefi_process_blocks(uefi, blocks, remaining, count, rd, false);
    uefi_process_blocks(uefi, blocks, remaining, count, rd, true);
}

//
// Original 0x307b8: production UEFI certificate presence.  Command 0x33
// returns {DWORD SecFea length, SecFea bytes} in a 12-byte reply (the
// untouched reply keeps the checked image's 0xCC stack fill); a zero
// length throws.  Without secure boot (SecFea bit 7) the check passes;
// otherwise the four production DPP items must all have a size, under a
// catch (...) that logs "Not all production uefi certificates are
// present" and fails the check.
//

uint32_t uefi_validate_production_certs(Uefi *uefi)
{
    unsigned char reply[12];
    memset(reply, 0xcc, sizeof(reply));
    uefi->channel->vtable->execute(uefi->channel, DRIVER_COMMAND_SECFEA, 0, 0, reply,
                                   sizeof(reply));

    uint32_t length;
    memcpy(&length, reply, sizeof(length));

    if (!length) {
        throw Error(10001, "Unable to get secure boot efuse state.");
    }

    if (!(reply[4] & 0x80)) {
        return 1;
    }

    try {
        std::vector<std::unique_ptr<char[]>> paths;

        for (uint32_t type = UefiCertPk; type <= UefiCertDbx; ++type) {
            paths.emplace_back(uefi_certificate_path(uefi, UefiCertModeProduction, type, false));
            dpp_file_size(uefi->channel, paths.back().get());
        }
    } catch (...) {
        return 0;
    }

    return 1;
}

}
