//
// driver_api.h
//
// Win32 imports used by the security driver channel, the secured state
// and the file helpers, and the driver channel object itself
// (driver_channel.cpp).
//

#ifndef NPETSEC_DRIVER_API_H
#define NPETSEC_DRIVER_API_H

#include "recovery_internal.h"
#include <windows.h>
#include <sddl.h>

namespace npetsec {

//
// Genuine imports by default; host tests replace them without opening a
// device.
//

struct DriverApi {
    decltype(&CreateMutexA) create_mutex;
    decltype(&WaitForSingleObject) wait;
    decltype(&ReleaseMutex) release;
    decltype(&CloseHandle) close;
    decltype(&DeviceIoControl) ioctl;
    decltype(&CreateFileA) create_file;
    decltype(&GetLastError) last_error;
    decltype(&Sleep) sleep;
    decltype(&ConvertStringSecurityDescriptorToSecurityDescriptorW) descriptor;
    decltype(&GetProcessHeap) process_heap;
    decltype(&HeapFree) heap_free;
    decltype(&SetEvent) set_event;
    decltype(&GetFileSize) file_size;
    decltype(&ReadFile) read_file;
    decltype(&DeleteFileA) delete_file;
    decltype(&SetFilePointer) file_pointer;
};

extern DriverApi driver_api;

//
// Security driver channel (original 0x32520 allocates it).  The Channel
// prefix carries the vtable {destroy, open, close, execute}.
//

struct DriverChannel {
    Channel base;
    LogContext log;
    SC_HANDLE manager;
    SC_HANDLE service;
    HANDLE device;
    uint32_t flags;
    SECURITY_ATTRIBUTES security;
    PSECURITY_DESCRIPTOR descriptor;

    DriverChannel();
    ~DriverChannel();
};

static_assert(offsetof(DriverChannel, base) == 0, "native channel prefix");

Channel *create_driver_channel();                                   // 0x32520
void channel_open(Channel *);                                       // 0x31220
void channel_close(Channel *);                                      // 0x3230c
void channel_execute(Channel *, uint32_t, const void *, uint32_t,   // 0x31314
                     void *, uint32_t);
void channel_throw_error(Channel *);                                // 0x318cc

}

#endif
