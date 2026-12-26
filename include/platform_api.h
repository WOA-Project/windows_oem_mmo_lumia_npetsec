//
// platform_api.h
//
// Win32 imports used by the later export families and the GPT partition
// helpers (partition.cpp).
//

#ifndef NPETSEC_PLATFORM_API_H
#define NPETSEC_PLATFORM_API_H

#include "recovery_internal.h"
#include <windows.h>
#include <cfgmgr32.h>

namespace npetsec {

//
// Additional Win32 imports used by the later export families.
// Production code binds the genuine imports; host tests replace individual
// entries so that no battery, library or device is touched.
//

struct PlatformApi {
    decltype(&LoadLibraryExW) load_library;
    decltype(&GetProcAddress) get_proc_address;
    decltype(&FreeLibrary) free_library;
    decltype(&CM_Get_Device_Interface_List_SizeW) interface_list_size;
    decltype(&CM_Get_Device_Interface_ListW) interface_list;
    decltype(&CreateFileW) create_file;
    decltype(&DeviceIoControl) ioctl;
    decltype(&CloseHandle) close;
    decltype(&GetLastError) last_error;
    decltype(&SetFilePointerEx) set_file_pointer;
    decltype(&WriteFile) write_file;
    decltype(&FlushFileBuffers) flush_file;
    decltype(&ReadFile) read_file;
    decltype(&CreateFileA) create_file_a;
    decltype(&CreateDirectoryA) create_directory;
};

extern PlatformApi platform_api;

//
// Original 0x237cc (partition.cpp): SHA-1 of the whole GPT partition of the
// given type; returns a new[] digest and stores its size.
//
unsigned char *hash_partition(LogContext *log, const GUID &type, uint32_t *size);

//
// FSG (modem EFS golden copy) partition type, original data 0x10072834.
//
extern const GUID PARTITION_TYPE_FSG;

//
// Original 0x233e0 (partition.cpp): reads the first *size bytes (the whole
// partition when *size is 0) of the GPT partition of the given type into a
// new[] buffer.
//
unsigned char *read_partition(LogContext *log, const GUID &type, uint32_t *size);

}

#endif
