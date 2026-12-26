//
// Library-wide runtime state: global objects, the platform API table,
// the last-error record and the per-export entry check.
//

#include "platform_api.h"
#include <windows.h>
#include <stdlib.h>
#include <string.h>
#include <new>

namespace npetsec {

//
// Globals at their original .data addresses.
//
Channel *g_channel;          // driver channel created by Init()
Config *g_config;           // config access mode (CAM) instance
void *g_log_file;             // log file handle, closed by ~LogContext
int32_t g_log_level;
int32_t g_last_error_code;           // last error code
char g_last_error_message[200];         // last error message

#define LAST_ERROR_MESSAGE_CHARS 200

//
// Indirection for every OS call that touches devices or files, so tests
// can substitute mocks.
//
PlatformApi platform_api = {
    LoadLibraryExW,
    GetProcAddress,
    FreeLibrary,
    CM_Get_Device_Interface_List_SizeW,
    CM_Get_Device_Interface_ListW,
    CreateFileW,
    DeviceIoControl,
    CloseHandle,
    GetLastError,
    SetFilePointerEx,
    WriteFile,
    FlushFileBuffers,
    ReadFile,
    CreateFileA,
    CreateDirectoryA
};

//
// Original 0x1d2f0: records the last error code and message.
//
void set_last_error(int32_t code, const char *message)
{
    g_last_error_code = code;
    strncpy_s(g_last_error_message, LAST_ERROR_MESSAGE_CHARS, message ? message : "", LAST_ERROR_MESSAGE_CHARS - 1);
}

//
// Original 0x1d33c: entry check shared by the exports; requires Init()
// and a CAM instance, then lets CAM authorize the export by name.
//
void enter_export(const char *export_name)
{
    if (!g_channel)
        throw Error(20008, "Library Init() not called.");

    if (!g_config)
        throw Error(10001, "Config Access Mode instance is null!");

    authorize_export(g_config, export_name);
}

LogContext::LogContext(const char *text) : name(0)
{
    size_t length = strlen(text);

    name = new (std::nothrow) char[length + 1];
    if (name)
        memcpy(name, text, length + 1);
}

LogContext::~LogContext()
{
    delete[] name;
    name = 0;

    if (g_log_file) {
        CloseHandle(g_log_file);
        g_log_file = 0;
    }
}

}
