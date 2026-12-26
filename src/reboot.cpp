//
// reboot.cpp
//
// Device reboot / shutdown and file-system flushing.
//
// Original object 0x7868/0x78b0: {vtable 0x1007232c, LogContext "Reboot",
// borrowed channel}; slot 0 is the reboot dispatcher (0x284bc), slot 1 the
// flush (0x28450).
//

#include "item_policy.h"
#include "qc_diag.h"
#include "reboot_api.h"

#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <memory>

namespace npetsec {

RebootApi reboot_api = {
    GetVolumeNameForVolumeMountPointW,
    CreateFileW,
    FlushFileBuffers,
    CreateFileA,
    WriteFile,
    CloseHandle,
    GetLastError,
    LookupPrivilegeValueW,
    GetCurrentProcess,
    OpenProcessToken,
    AdjustTokenPrivileges,
    InitiateSystemShutdownExW,
    LoadLibraryExA,
    GetProcAddress,
};

namespace {

//
// Boot methods (second export argument).
//

enum BootMethod : int32_t {
    BootMethodModemRestart     = 0,     // modem DIAG offline + reset
    BootMethodReboot           = 1,     // InitiateSystemShutdownExW reboot
    BootMethodShellChrome      = 2,     // Shell_RequestShutdown
    BootMethodSecureWatchdog   = 3,     // security driver secure WD reset
    BootMethodModemReboot      = 4,     // modem subsystem reset only
    BootMethodShutdown         = 5,     // InitiateSystemShutdownExW power off
};

//
// Boot modes (first export argument) and the UEFI hint letter for each.
//

#define BOOT_MODE_IGNORE 4
#define BOOT_MODE_LAST   6

static const char boot_mode_hints[BOOT_MODE_LAST + 1] = {'N', 'S', 'Y', 'Z', 0, 'M', 'A'};

#define DRIVER_COMMAND_SWD         0x02
#define DRIVER_COMMAND_UEFI_WRITE  0x29
#define SWD_SECURE_WATCHDOG_RESET  3

#define BOOT_HINT_FILE "C:\\efiesp\\mmo_uefi_start_flag.txt"
#define BOOT_HINT_VARIABLE L"UefiStartFlag"

//
// UEFI variable write request for the boot hint (command 0x29): name
// (40 UTF-16 units, unwritten tail as allocated), vendor GUID at 0x50,
// data size 4 at 0x60, attributes 7 (NV | BS | RT) at 0x64, data at 0x68;
// the block is 0x6f bytes (three unwritten tail bytes).
//

#define UEFI_WRITE_NAME_CAPACITY   0x28
#define UEFI_WRITE_GUID_OFFSET     0x50
#define UEFI_WRITE_SIZE_OFFSET     0x60
#define UEFI_WRITE_ATTR_OFFSET     0x64
#define UEFI_WRITE_DATA_OFFSET     0x68
#define UEFI_WRITE_REQUEST_BYTES   0x6f
#define UEFI_VARIABLE_NV_BS_RT     7

//
// Vendor GUID bytes (original 0x100725ec, "ikoNGaIUDGeneric").
//

static const unsigned char boot_hint_vendor[16] = {
    0x69, 0x6b, 0x6f, 0x4e, 0x47, 0x61, 0x49, 0x55,
    0x44, 0x47, 0x65, 0x6e, 0x65, 0x72, 0x69, 0x63,
};

#define MODEM_MODE_OFFLINE 1
#define MODEM_MODE_RESET   2
#define MODEM_RESTART_DELAY 2000

#define VOLUME_NAME_CAPACITY 100

struct Reboot {
    LogContext log;
    Channel *channel;
    explicit Reboot(Channel *transport) : log("Reboot"), channel(transport) {}
};

Error formatted(int32_t code, const char *format, int32_t value)
{
    char message[160];
    sprintf_s(message, format, value);
    return Error(code, message);
}

//
// Original 0x2a254: flush one volume, given either a mount point (whose
// volume GUID path is looked up and stripped of its trailing backslash)
// or a device path.  Access-denied volumes are skipped; any other failure
// is reported as a failed flush.  FlushFileBuffers' result is ignored.
//
void flush_volume(Reboot *, const char *mount_point, const char *device)
{
    std::unique_ptr<wchar_t[]> wide_mount;
    std::unique_ptr<wchar_t[]> wide_device;
    wchar_t volume[VOLUME_NAME_CAPACITY];

    if (mount_point) {
        const size_t length = strlen(mount_point) + 1;
        wide_mount.reset(new wchar_t[length]);
        swprintf_s(wide_mount.get(), length, L"%hs", mount_point);
    }

    if (device) {
        const size_t length = strlen(device) + 1;
        wide_device.reset(new wchar_t[length]);
        swprintf_s(wide_device.get(), length, L"%hs", device);
    }

    if (!wide_device) {
        if (!wide_mount) {
            throw Error(10001, "wpath should not be null");
        }

        if (!reboot_api.volume_name(wide_mount.get(), volume, VOLUME_NAME_CAPACITY)) {
            if (reboot_api.last_error() != ERROR_ACCESS_DENIED) {
                throw Error(20003, "Failed to flush all volumes.");
            }

            //
            // "Skipping volume due to access restrictions %ls (%ls): %d"
            //

            return;
        }

        //
        // Checked-image range check on the trailing-backslash index.
        //

        const size_t last = wcslen(volume) - 1;

        if (last >= VOLUME_NAME_CAPACITY) {
            __fastfail(FAST_FAIL_RANGE_CHECK_FAILURE);
        }

        volume[last] = L'\0';

    } else {
        wcscpy_s(volume, VOLUME_NAME_CAPACITY, wide_device.get());
    }

    HANDLE handle = reboot_api.create_file(volume, GENERIC_READ | GENERIC_WRITE,
                                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                           0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);

    if (handle == INVALID_HANDLE_VALUE) {
        if (reboot_api.last_error() != ERROR_ACCESS_DENIED) {
            throw Error(20003, "Failed to flush all volumes.");
        }

        return;
    }

    reboot_api.flush_file(handle);
    reboot_api.close(handle);
}

//
// Original 0x28450 (vtable slot 1): flush the EFI system, DPP and data
// volumes and the C: device, then sync the modem file system over DIAG.
//
void reboot_flush(Reboot *reboot)
{
    flush_volume(reboot, "C:\\EFIESP\\", 0);
    flush_volume(reboot, "C:\\DPP\\", 0);
    flush_volume(reboot, "C:\\Data\\", 0);
    flush_volume(reboot, 0, "\\\\.\\C:");

    QcDiagFs fs;
    efs_hello(&fs);
    efs_sync_root(&fs);
}

//
// Original 0x2aa80: record the boot mode hint for UEFI, both as a one
// letter file on the EFI system partition and as the UefiStartFlag
// variable (command 0x29).  Either succeeding is enough; failures of each
// are only logged (the variable write's transport errors are caught).
// Mode 4 ("ignore") records nothing.
//
void record_boot_mode(Reboot *reboot, int32_t mode)
{
    if (static_cast<uint32_t>(mode) > BOOT_MODE_LAST) {
        throw Error(30002, "Unknown boot mode encountered.");
    }

    if (mode == BOOT_MODE_IGNORE) {
        return;
    }

    const char hint = boot_mode_hints[mode];
    uint32_t written = 0;

    //
    // "Writing boot mode hint '%c'."
    //

    HANDLE file = reboot_api.create_hint_file(BOOT_HINT_FILE, GENERIC_WRITE, 0, 0, CREATE_ALWAYS,
                                              FILE_ATTRIBUTE_NORMAL, 0);

    if (file == INVALID_HANDLE_VALUE) {
        //
        // "Creating boot mode hint file failed: %x."
        //

    } else {
        DWORD transferred;

        if (reboot_api.write_file(file, &hint, 1, &transferred, 0)) {
            ++written;
        }

        reboot_api.close(file);
    }

    const int32_t value = hint;
    std::unique_ptr<unsigned char[]> request(new unsigned char[UEFI_WRITE_REQUEST_BYTES]);
    const uint32_t size = sizeof(value);
    const uint32_t attributes = UEFI_VARIABLE_NV_BS_RT;

    try {
        wcscpy_s(reinterpret_cast<wchar_t *>(request.get()), UEFI_WRITE_NAME_CAPACITY,
                 BOOT_HINT_VARIABLE);
        memcpy(request.get() + UEFI_WRITE_GUID_OFFSET, boot_hint_vendor, sizeof(boot_hint_vendor));
        memcpy(request.get() + UEFI_WRITE_SIZE_OFFSET, &size, sizeof(size));
        memcpy(request.get() + UEFI_WRITE_ATTR_OFFSET, &attributes, sizeof(attributes));
        memcpy_s(request.get() + UEFI_WRITE_DATA_OFFSET, sizeof(value), &value, sizeof(value));
        reboot->channel->vtable->execute(reboot->channel, DRIVER_COMMAND_UEFI_WRITE,
                                         request.get(), UEFI_WRITE_REQUEST_BYTES, 0, 0);
        ++written;

    } catch (const TransportErrorCode &) {
        //
        // "Writing UEFI boot mode hint failed: %d."
        //

    } catch (const Error &) {
        //
        // "Writing UEFI boot mode hint failed: %s (%d)."
        //
    }

    if (!written) {
        throw Error(20001, "Writing UEFI boot mode hint failed!");
    }
}

//
// Original 0x2a67c: reboot methods handled by Windows or the security
// driver.  The flush runs first unless skipped.  The token handle is not
// closed on the privilege error paths and the shell chrome library is
// never freed, as in the original.
//
void reboot_windows(Reboot *reboot, int32_t method, int32_t skip_flush)
{
    if (!skip_flush) {
        reboot_flush(reboot);
    }

    if (method == BootMethodReboot || method == BootMethodShutdown) {
        //
        // "Initiating HW reset"
        //

        HANDLE token = 0;
        TOKEN_PRIVILEGES privileges = {};

        privileges.PrivilegeCount = 1;
        privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

        if (!reboot_api.lookup_privilege(0, L"SeShutdownPrivilege",
                                         &privileges.Privileges[0].Luid)) {
            throw formatted(10000, "Unable to get shutdown privilege value (%d).",
                            reboot_api.last_error());
        }

        if (!reboot_api.open_token(reboot_api.current_process(),
                                   TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
            throw formatted(10000, "Unable to open process token (%d).", reboot_api.last_error());
        }

        if (!reboot_api.adjust_privileges(token, FALSE, &privileges, 0, 0, 0)) {
            throw formatted(10000, "Unable to adjust process token privileges (%d).",
                            reboot_api.last_error());
        }

        if (!reboot_api.shutdown(0, 0, 0, TRUE, method == BootMethodReboot, 0)) {
            throw formatted(10000, "Unable to initiate system shutdown (%d).",
                            reboot_api.last_error());
        }

        reboot_api.close(token);
        return;
    }

    switch (method) {
    case BootMethodModemRestart:
        throw Error(20011, "This function is not supported.");

    case BootMethodShellChrome: {
        //
        // "Requesting reboot from shell chrome API"
        //

        HMODULE library = reboot_api.load_library("shellchromeapi.dll", 0,
                                                  LOAD_IGNORE_CODE_AUTHZ_LEVEL);

        if (!library) {
            throw formatted(10001, "Unable to load chrome API: %d", reboot_api.last_error());
        }

        const ShellRequestShutdown request = reinterpret_cast<ShellRequestShutdown>(
            reboot_api.get_proc_address(library, "Shell_RequestShutdown"));

        if (!request) {
            throw Error(10001, "Unable to get RequestShutdown method from chrome API.");
        }

        const HRESULT result = request(1);

        if (result < 0) {
            throw Error(10000, "Unable to reboot device.");
        }

        return;
    }

    case BootMethodSecureWatchdog: {
        //
        // "Requesting to start secure WD reset."  The request's second
        // word is never written (checked-image 0xCC fill).
        //

        uint32_t request[2] = {SWD_SECURE_WATCHDOG_RESET, 0xccccccccu};
        uint32_t reply = 0xccccccccu;

        reboot->channel->vtable->execute(reboot->channel, DRIVER_COMMAND_SWD, request,
                                         sizeof(request), &reply, sizeof(reply));
        return;
    }

    case BootMethodModemReboot:
        throw Error(20011, "This function is not supported.");

    default:
        throw Error(30002, "Unknown boot method encountered.");
    }
}

//
// Original 0x284bc (vtable slot 0): modem-driven methods 0 and 4 are
// handled over DIAG, everything else by 0x2a67c.
//
void reboot_execute(Reboot *reboot, int32_t method, int32_t skip_flush)
{
    if (method != BootMethodModemRestart && method != BootMethodModemReboot) {
        reboot_windows(reboot, method, skip_flush);
        return;
    }

    if (!skip_flush) {
        reboot_flush(reboot);
    }

    QcDiagReboot modem;

    if (method == BootMethodModemRestart) {
        //
        // "Requesting modem to restart device."
        //

        diag_set_mode(&modem, MODEM_MODE_OFFLINE);
        driver_api.sleep(MODEM_RESTART_DELAY);
        diag_set_mode(&modem, MODEM_MODE_RESET);

    } else {
        //
        // "Requesting modem reboot."
        //

        diag_reset_modem(&modem);
    }
}

}

}

using namespace npetsec;

//
// NPETSEC_FlushFilesystems (original 0x16094).
//

extern "C" NPETSEC_STATUS NPETSEC_FlushFilesystems(void)
{
    return boundary([&]() {
        enter_export("NPETSEC_FlushFilesystems");

        Reboot reboot(g_channel);
        reboot_flush(&reboot);
    });
}

//
// NPETSEC_RebootDevice (original 0x18560).  The boot mode is authorized
// first; a modem reboot only accepts the "ignore" mode.
//

extern "C" NPETSEC_STATUS NPETSEC_RebootDevice(int32_t mode, int32_t method)
{
    return boundary([&]() {
        enter_export("NPETSEC_RebootDevice");

        authorize_boot_method(g_config, mode);

        Reboot reboot(g_channel);

        if (method == BootMethodModemReboot && mode != BOOT_MODE_IGNORE) {
            throw Error(30002, "Only 'ignore' mode allowed with modem restart.");
        }

        record_boot_mode(&reboot, mode);
        reboot_execute(&reboot, method, 0);
    });
}

//
// NPETSEC_RebootDeviceSkipFlush (original 0x15f74).  Unlike
// NPETSEC_RebootDevice, the mode/method pairing is checked before the
// boot mode is authorized.
//

extern "C" NPETSEC_STATUS NPETSEC_RebootDeviceSkipFlush(int32_t mode, int32_t method)
{
    return boundary([&]() {
        enter_export("NPETSEC_RebootDeviceSkipFlush");

        if (method == BootMethodModemReboot && mode != BOOT_MODE_IGNORE) {
            throw Error(30002, "Only 'ignore' mode allowed with modem restart.");
        }

        authorize_boot_method(g_config, mode);

        Reboot reboot(g_channel);
        record_boot_mode(&reboot, mode);
        reboot_execute(&reboot, method, 1);
    });
}
