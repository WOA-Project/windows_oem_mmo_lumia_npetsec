//
// lifecycle_internal.h
//
// Library initialization state and the helpers shared between the
// lifecycle, configuration (CAM), elevation and diagnostic teardown code.
//

#ifndef NPETSEC_LIFECYCLE_INTERNAL_H
#define NPETSEC_LIFECYCLE_INTERNAL_H

#include "driver_api.h"

namespace npetsec {

//
// Library-wide state (lifecycle.cpp).
//

extern int32_t g_init_count;                    // 0x10085f88
extern char *g_log_file_name;                   // 0x10085f84
extern char *g_log_file_name_copy;              // 0x10085fa8
extern void *g_diag_listener;                   // 0x10085f9c
extern void (*g_ssm_resync_callback)();         // 0x10085fa0
extern int32_t g_init_reset_flag;               // 0x10085a94

//
// Initialization and teardown.
//

NPETSEC_STATUS library_init(const char *, int32_t);                 // 0x1cf84
void ssm_resync();                                                  // 0x1d250
void destroy_diag_listener();                                       // 0x3dcdc
void diag_listener_delete(void *, uint32_t);                        // 0x0b0a0

//
// "Disable SSM" registry switch (HKLM\Software\OEM\MMO\NPETSEC).
//

struct RegistryApi {
    decltype(&RegCreateKeyExW) create;
    decltype(&RegGetValueW) get;
    decltype(&RegCloseKey) close;
};

extern RegistryApi registry_api;

uint32_t is_ssm_disabled();                                         // 0x10518

//
// Configuration access mode (CAM) objects.
//

extern const ConfigVtable base_config_methods;

void config_change_mode(Config *, int32_t, int32_t);                // 0x13d84
Config *create_secured_config(Channel *);                           // 0x260c8
void secured_config_refresh(Config *);                              // 0x26084
void check_elevation(Config *, int32_t);                            // 0x139f8

//
// DPP file access and UEFI certificate states (elevation.cpp).
//

uint32_t dpp_file_size(Channel *, const char *);                    // 0x12270
void dpp_read_file(Channel *, const char *, uint32_t, void *, uint32_t);   // 0x12368
void get_uefi_cert_states(Channel *, uint32_t *);                   // 0x30a40

//
// Shared prefix of the DiagCSI listener object.
//

struct DiagnosticPrefix {
    LogContext log;
    HANDLE device;
    HANDLE notification_event;
    HANDLE thread;
    HANDLE wake_event;
    HANDLE completion_event;

    explicit DiagnosticPrefix(const char *name)
        : log(name),
          device(0),
          notification_event(0),
          thread(0),
          wake_event(0),
          completion_event(0)
    {
    }
};

}

#endif
