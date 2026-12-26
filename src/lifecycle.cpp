//
// lifecycle.cpp
//
// Library initialization, teardown and configuration access mode (CAM)
// exports.
//
// NPETSEC_Init is reference counted. The first reference opens the secure
// driver channel and creates the CAM object: a plain base Config when the
// device reports a non-zero security level byte or SSM is disabled in the
// registry, otherwise the secured (SSM-backed) Config from secured_state.cpp.
//

#include "lifecycle_internal.h"
#include "sec_constants.h"

#include <new>
#include <stdlib.h>

namespace npetsec {

//
// Library-wide state. The DAT_ names keep the original data addresses.
//

int32_t g_init_count;           // Init reference count (signed, clamped at 0 by Deinit)
char *g_log_file_name;             // _strdup'ed log file name (or null)
char *g_log_file_name_copy;             // second _strdup'ed copy of the log file name
void *g_diag_listener;             // DiagCSI/SSM listener singleton (QcDiagDci)
void (*g_ssm_resync_callback)();         // SSM resync callback, invoked when the modem comes back
int32_t g_init_reset_flag;           // reset to 0 by the first Init
RegistryApi registry_api = {RegCreateKeyExW, RegGetValueW, RegCloseKey};

//
// Log masks selected by Init when a log file name is supplied.
//

#define LOG_LEVEL_VERBOSE     (-17)
#define LOG_LEVEL_SUPPRESSED  0x22

#define DESTRUCTOR_FLAG_DELETE 1

//
// Scalar deleting destructor slot of the base Config vtable.
//

static void DestroyBaseConfig(Config *config, uint32_t flags)
{
    config->~Config();

    if (flags & DESTRUCTOR_FLAG_DELETE) {
        operator delete(config);
    }
}

const ConfigVtable base_config_methods = {DestroyBaseConfig, config_change_mode};

//
// config_change_mode - base Config::ChangeMode (original 0x10013d84).
//
// Validates the requested mode first (cam_mode_name throws for an illegal
// CAM) and does nothing when it is already current. Entering Open always
// requires elevation in strict mode; entering SwUpdate, Diagnostics,
// Service or FieldMedic requires (non-strict) elevation only for external
// requests; Restricted never does. The mode is only stored after the
// elevation check (check_elevation, which throws when denied) has passed.
//

void config_change_mode(Config *config, int32_t mode, int32_t external)
{
    cam_mode_name(mode);

    if (config->mode == mode) {
        return;
    }

    switch (mode) {
    case CamRestricted:
        break;

    case CamSwUpdate:
    case CamDiagnostics:
    case CamService:
    case CamFieldMedic:
        if (external) {
            check_elevation(config, 0);
        }

        break;

    case CamOpen:
        check_elevation(config, 1);
        break;
    }

    config->mode = mode;
}

//
// read_security_level - read the device security level byte (original 0x100104ac).
//
// Command 0x46 returns one byte. Non-zero means the device is not running
// in secure (SSM-enforced) mode.
//

uint32_t read_security_level(Channel *channel)
{
    uint8_t level = 0;

    channel->vtable->execute(channel, SecCmdGetSecurityLevel, 0, 0, &level, 1);
    return level;
}

//
// is_ssm_disabled - is SSM disabled by policy? (original 0x10010518)
//
// Reads HKLM\Software\OEM\MMO\NPETSEC "DisableSsm" through RegCreateKeyExW
// (KEY_READ) and RegGetValueW with flags 0x18 (RRF_RT_REG_DWORD |
// RRF_RT_REG_BINARY, kept numeric as in the original). Returns 1 only when
// the value exists and is non-zero; any failure means "not disabled".
//

uint32_t is_ssm_disabled()
{
    HKEY key = 0;
    DWORD disposition = 0;

    if (registry_api.create(HKEY_LOCAL_MACHINE,
                            L"Software\\OEM\\MMO\\NPETSEC",
                            0,
                            0,
                            0,
                            KEY_READ,
                            0,
                            &key,
                            &disposition) != ERROR_SUCCESS) {
        return 0;
    }

    DWORD value = 0;
    DWORD size = sizeof(value);
    LSTATUS result = registry_api.get(key, 0, L"DisableSsm", 0x18, 0, &value, &size);

    registry_api.close(key);

    return result == ERROR_SUCCESS && value != 0;
}

//
// ssm_resync - SSM resync callback (original 0x1001d250).
//
// Installed in g_ssm_resync_callback by Init and called by the DiagCSI listener when
// the modem becomes ready again: refreshes the secured state when the
// secured Config is in use (secure device, SSM not disabled).
//

void ssm_resync()
{
    LogContext temporary("Config");

    if (g_config && !read_security_level(g_channel) && !is_ssm_disabled()) {
        secured_config_refresh(g_config);
    }
}

//
// destroy_diag_listener - destroy the DiagCSI listener singleton (original 0x1003dcdc).
//

void destroy_diag_listener()
{
    if (g_diag_listener) {
        diag_listener_delete(g_diag_listener, DESTRUCTOR_FLAG_DELETE);
    }

    g_diag_listener = 0;
}

//
// library_init - shared body of NPETSEC_Init / NPETSEC_InitSuppressedLogging
// (original 0x1001cf84).
//
// Resets the last error and takes a reference; only the first reference
// initializes. On failure the channel is destroyed, the reference is rolled
// back and the recorded status is returned. The log-file strings are not
// released on failure (as in the original).
//

NPETSEC_STATUS library_init(const char *logfile, int32_t suppressed)
{
    set_last_error(0, 0);

    //
    // The reference count is a signed 32-bit value updated with unsigned
    // wrap-around semantics.
    //

    g_init_count = static_cast<int32_t>(static_cast<uint32_t>(g_init_count) + 1);

    if (g_init_count > 1) {
        return 0;
    }

    try {
        g_init_reset_flag = 0;

        if (!logfile) {
            g_log_file_name = 0;
        } else {
            g_log_level = suppressed ? LOG_LEVEL_SUPPRESSED : LOG_LEVEL_VERBOSE;
            g_log_file_name_copy = _strdup(logfile);
            g_log_file_name = _strdup(logfile);
        }

        //
        // Open the secure driver channel.
        //

        g_channel = create_driver_channel();
        g_channel->vtable->initialize(g_channel);

        g_ssm_resync_callback = ssm_resync;

        //
        // Pick the CAM implementation: base Config when the device is not
        // secure or SSM is disabled, otherwise the secured Config.
        //

        LogContext temporary("Config");

        if (read_security_level(g_channel) || is_ssm_disabled()) {
            g_config = new Config(g_channel, &base_config_methods);
        } else {
            g_config = create_secured_config(g_channel);
        }

        return 0;

    } catch (const Error &error) {
        if (g_channel) {
            g_channel->vtable->destroy(g_channel, DESTRUCTOR_FLAG_DELETE);
        }

        g_channel = 0;
        set_last_error(error.code, error.message.c_str());

    } catch (...) {
        if (g_channel) {
            g_channel->vtable->destroy(g_channel, DESTRUCTOR_FLAG_DELETE);
        }

        g_channel = 0;
        set_last_error(10001, "Unknown error initializing npetsec.");
    }

    g_init_count = static_cast<int32_t>(static_cast<uint32_t>(g_init_count) - 1);

    return g_last_error_code;
}

} // namespace npetsec

extern "C" NPETSEC_STATUS NPETSEC_Init(const char *logfile)
{
    return npetsec::library_init(logfile, 0);
}

extern "C" NPETSEC_STATUS NPETSEC_InitSuppressedLogging(const char *logfile)
{
    return npetsec::library_init(logfile, 1);
}

//
// NPETSEC_Deinit
//
// Drops a reference without resetting the last error. Only when the count
// reaches exactly zero: destroy the CAM object, close and destroy the
// channel, destroy the DiagCSI listener, then free the log-file strings.
// A negative count (unbalanced Deinit) is clamped back to zero.
//

extern "C" void NPETSEC_Deinit()
{
    using namespace npetsec;

    g_init_count = static_cast<int32_t>(static_cast<uint32_t>(g_init_count) - 1);

    if (g_init_count == 0) {
        if (g_config) {
            g_config->vtable->destroy(g_config, DESTRUCTOR_FLAG_DELETE);
            g_config = 0;
        }

        if (g_channel) {
            g_channel->vtable->close(g_channel);
            g_channel->vtable->destroy(g_channel, DESTRUCTOR_FLAG_DELETE);
            g_channel = 0;
        }

        destroy_diag_listener();

        if (g_log_file_name) {
            free(g_log_file_name_copy);
            g_log_file_name_copy = 0;

            free(g_log_file_name);
            g_log_file_name = 0;
        }
    }

    if (g_init_count < 0) {
        g_init_count = 0;
    }
}

//
// NPETSEC_GetSupportedSecurityLevel
//
// Publishes 1 when the device security level byte is zero (secure device),
// otherwise 0.
//

extern "C" NPETSEC_STATUS NPETSEC_GetSupportedSecurityLevel(uint32_t *level)
{
    return npetsec::boundary([&] {
        npetsec::enter_export("NPETSEC_GetSupportedSecurityLevel");
        npetsec::LogContext temporary("Config");

        *level = npetsec::read_security_level(npetsec::g_channel) == 0;
    });
}

extern "C" NPETSEC_STATUS NPETSEC_GetConfigAccessMode(int32_t *mode)
{
    return npetsec::boundary([&] {
        npetsec::enter_export("NPETSEC_GetConfigAccessMode");

        if (!mode) {
            throw npetsec::Error(30002, "'mode' is null.");
        }

        *mode = npetsec::g_config->mode;
    });
}

//
// NPETSEC_SetConfigAccessMode / NPETSEC_SetConfigAccessModeExternal
//
// Change the CAM through the Config vtable; the external variant passes
// external = 1, which makes non-Open transitions require elevation too.
//

extern "C" NPETSEC_STATUS NPETSEC_SetConfigAccessMode(int32_t mode)
{
    return npetsec::boundary([&] {
        npetsec::enter_export("NPETSEC_SetConfigAccessMode");

        npetsec::Config *config = npetsec::g_config;

        config->vtable->change(config, mode, 0);
    });
}

extern "C" NPETSEC_STATUS NPETSEC_SetConfigAccessModeExternal(int32_t mode)
{
    return npetsec::boundary([&] {
        npetsec::enter_export("NPETSEC_SetConfigAccessModeExternal");

        npetsec::Config *config = npetsec::g_config;

        config->vtable->change(config, mode, 1);
    });
}
