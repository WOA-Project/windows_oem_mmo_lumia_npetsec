//
// reboot_api.h
//
// Win32 imports used by the reboot and file-system flush paths
// (reboot.cpp).
//

#ifndef NPETSEC_REBOOT_API_H
#define NPETSEC_REBOOT_API_H

#include "recovery_internal.h"
#include <windows.h>

namespace npetsec {

//
// Win32 imports used by the reboot and file-system flush paths.
// Production code binds the genuine imports; host tests replace every
// entry so that no volume is flushed, no file is written and nothing is
// shut down.
//

typedef HRESULT (WINAPI *ShellRequestShutdown)(DWORD reason);

struct RebootApi {
    decltype(&GetVolumeNameForVolumeMountPointW) volume_name;
    decltype(&CreateFileW) create_file;
    decltype(&FlushFileBuffers) flush_file;
    decltype(&CreateFileA) create_hint_file;
    decltype(&WriteFile) write_file;
    decltype(&CloseHandle) close;
    decltype(&GetLastError) last_error;
    decltype(&LookupPrivilegeValueW) lookup_privilege;
    decltype(&GetCurrentProcess) current_process;
    decltype(&OpenProcessToken) open_token;
    decltype(&AdjustTokenPrivileges) adjust_privileges;
    decltype(&InitiateSystemShutdownExW) shutdown;
    decltype(&LoadLibraryExA) load_library;
    decltype(&GetProcAddress) get_proc_address;
};

extern RebootApi reboot_api;

}

#endif
