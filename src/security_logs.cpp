//
// Security log file exports.
//
// Selectors 0, 2 and 4 name plain files on the main OS volume; selectors
// 1 and 3 name DPP files reached through the driver channel.  The path
// table comes from the original selector helpers 0x13898/0x13978.
//

#include "lifecycle_internal.h"
#include <stdio.h>
#include <string.h>

using namespace npetsec;

enum SecurityLogFile : int32_t {
    SecurityLogDriver = 0,              // mmo_sec_driver_log.txt
    SecurityLogSecLabel = 1,            // DPP \MMO\seclabel.log
    SecurityLogNvUpdater = 2,           // nvupdater.log
    SecurityLogCustomerNvi = 3,         // DPP \MMO\customer_nvi_log.txt
    SecurityLogSimLock = 4              // simlock.log
};

#define DRIVER_COMMAND_DPP_DELETE       0x22
#define DPP_PATH_CHARS                  150
#define DELETE_RETRY_LIMIT              4
#define DELETE_RETRY_DELAY_MS           100

namespace {

const char *const paths[] = {
#include "security_log_paths.inc"
};

bool is_dpp(int32_t selector)
{
    return selector == SecurityLogSecLabel || selector == SecurityLogCustomerNvi;
}

const char *file_path(int32_t selector)
{
    if (selector == SecurityLogDriver ||
        selector == SecurityLogNvUpdater ||
        selector == SecurityLogSimLock) {

        return paths[selector];
    }

    throw Error(30002, "Unknown security log file specified.");
}

const char *dpp_path(int32_t selector)
{
    if (is_dpp(selector))
        return paths[selector];

    throw Error(10001, "Invalid file for DPP access");
}

//
// Throws status with the formatted Win32 last error.
//
void file_error(int32_t status, const char *format)
{
    char text[160];
    sprintf_s(text, format, static_cast<int32_t>(driver_api.last_error()));
    throw Error(status, text);
}

HANDLE open_file(int32_t selector)
{
    HANDLE file = driver_api.create_file(file_path(selector),
                                         FILE_READ_DATA,
                                         0,
                                         0,
                                         OPEN_EXISTING,
                                         FILE_ATTRIBUTE_NORMAL,
                                         0);
    if (file == INVALID_HANDLE_VALUE)
        file_error(30003, "The log file does not exist or cannot be read: %d");

    return file;
}

uint32_t log_size(int32_t selector)
{
    if (is_dpp(selector))
        return dpp_file_size(g_channel, dpp_path(selector));

    HANDLE file = open_file(selector);
    DWORD size = driver_api.file_size(file, 0);
    driver_api.close(file);

    if (size == INVALID_FILE_SIZE)
        file_error(30003, "The log file cannot be read: %d");

    return size;
}

uint32_t read_log(int32_t selector, void *output, uint32_t capacity, uint32_t offset)
{
    if (is_dpp(selector)) {
        uint32_t size = log_size(selector);
        if (offset >= size)
            return 0;

        uint32_t count = capacity;
        if (size < offset + capacity)
            count = size - offset;

        dpp_read_file(g_channel, dpp_path(selector), offset, output, count);
        return count;
    }

    HANDLE file = open_file(selector);
    DWORD size = driver_api.file_size(file, 0);
    if (size == INVALID_FILE_SIZE) {
        driver_api.close(file);
        file_error(30003, "The log file cannot be read: %d");
    }

    DWORD count = 0;

    if (offset <= size) {
        if (driver_api.file_pointer(file, static_cast<LONG>(offset), 0, FILE_BEGIN) ==
            INVALID_SET_FILE_POINTER) {

            driver_api.close(file);
            file_error(20002, "Unable to position file pointer: (%d)");
        }

        if (!driver_api.read_file(file, output, capacity, &count, 0)) {
            driver_api.close(file);
            file_error(30003, "The log file cannot be read: %d");
        }
    }

    driver_api.close(file);
    return count;
}

}

//
// Original 0x174d5.
//
extern "C" NPETSEC_STATUS NPETSEC_GetSecurityLogFileSize(int32_t selector, uint32_t *size)
{
    return boundary([&] {
        enter_export("NPETSEC_GetSecurityLogFileSize");

        if (!size)
            throw Error(30002, "size is null.");

        *size = log_size(selector);
    });
}

//
// Original 0x17335.  *eof is set when fewer bytes than requested were read.
//
extern "C" NPETSEC_STATUS NPETSEC_ReadSecurityLogFile(int32_t selector, void *output,
                                                      uint32_t *size, uint32_t offset, uint32_t *eof)
{
    return boundary([&] {
        enter_export("NPETSEC_ReadSecurityLogFile");

        if (!output)
            throw Error(30002, "buffer is null.");

        if (!size)
            throw Error(30002, "size is null.");

        if (!eof)
            throw Error(30002, "eof is null.");

        *eof = 0;

        uint32_t count = read_log(selector, output, *size, offset);
        if (count < *size)
            *eof = 1;

        *size = count;
    });
}

//
// Original 0x17259.
//
extern "C" NPETSEC_STATUS NPETSEC_DeleteSecurityLogFile(int32_t selector)
{
    return boundary([&] {
        enter_export("NPETSEC_DeleteSecurityLogFile");

        if (is_dpp(selector)) {
            wchar_t path[DPP_PATH_CHARS] = {};
            swprintf_s(path, DPP_PATH_CHARS, L"%hs", dpp_path(selector));

            Channel *channel = g_channel;
            channel->vtable->execute(channel, DRIVER_COMMAND_DPP_DELETE, path, sizeof(path), 0, 0);
            return;
        }

        const char *path = file_path(selector);
        unsigned failures = 0;

        for (;;) {
            if (driver_api.delete_file(path) || failures > DELETE_RETRY_LIMIT - 1)
                break;

            driver_api.sleep(DELETE_RETRY_DELAY_MS);
            ++failures;
        }

        //
        // Quirk: even a successful fifth call throws after the original
        // four failed attempts.
        //
        if (failures == DELETE_RETRY_LIMIT)
            file_error(20001, "Unable to delete file (%d).");
    });
}
