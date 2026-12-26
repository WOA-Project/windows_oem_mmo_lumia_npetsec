//
// file_services.cpp
//
// NPETSEC_CopyFile: plain Win32 file copy performed in 1 KB chunks.
//

#include "recovery_internal.h"

#include <windows.h>
#include <stdio.h>

using namespace npetsec;

#define COPY_CHUNK_BYTES 1024

//
// ThrowLastFileError
//
// Formats the calling thread's last Win32 error into the given printf-style
// message (one %d) and throws it as an Error with the given status code.
// Never returns.
//

static void ThrowLastFileError(int32_t code, const char *format)
{
    char text[200];

    sprintf_s(text, sizeof(text), format, static_cast<int32_t>(GetLastError()));
    throw Error(code, text);
}

//
// NPETSEC_CopyFile
//
// Copies source to target (created or truncated). The source size is read
// once up front and exactly that many bytes are copied. Errors:
//   20002 - the source cannot be opened, sized or read;
//   20001 - the target cannot be created or written (including short writes).
// Both handles are closed on every path; the partially written target is
// left in place on failure, as in the original.
//

extern "C" NPETSEC_STATUS NPETSEC_CopyFile(const char *source, const char *target)
{
    return boundary([&]() {
        enter_export("NPETSEC_CopyFile");

        HANDLE sourceFile = CreateFileA(source,
                                        GENERIC_READ,
                                        0,
                                        0,
                                        OPEN_EXISTING,
                                        FILE_ATTRIBUTE_NORMAL,
                                        0);

        if (sourceFile == INVALID_HANDLE_VALUE) {
            ThrowLastFileError(20002, "Unable to open source file (%d)");
        }

        DWORD remaining = GetFileSize(sourceFile, 0);

        if (remaining == INVALID_FILE_SIZE) {
            CloseHandle(sourceFile);
            ThrowLastFileError(20002, "Unable to determine source file size (%d)");
        }

        HANDLE targetFile = CreateFileA(target,
                                        GENERIC_WRITE,
                                        0,
                                        0,
                                        CREATE_ALWAYS,
                                        FILE_ATTRIBUTE_NORMAL,
                                        0);

        if (targetFile == INVALID_HANDLE_VALUE) {
            CloseHandle(sourceFile);
            ThrowLastFileError(20001, "Unable to create target file: %d");
        }

        unsigned char chunk[COPY_CHUNK_BYTES];

        while (remaining) {
            DWORD chunkBytes = remaining < sizeof(chunk) ? remaining : static_cast<DWORD>(sizeof(chunk));
            DWORD bytesRead = 0;
            DWORD bytesWritten = 0;

            if (!ReadFile(sourceFile, chunk, chunkBytes, &bytesRead, 0)) {
                CloseHandle(targetFile);
                CloseHandle(sourceFile);
                ThrowLastFileError(20002, "Unable to read source file: %d");
            }

            if (!WriteFile(targetFile, chunk, bytesRead, &bytesWritten, 0) || bytesWritten != bytesRead) {
                CloseHandle(targetFile);
                CloseHandle(sourceFile);
                ThrowLastFileError(20001, "Unable to write target file: %d");
            }

            remaining -= bytesRead;
        }

        CloseHandle(targetFile);
        CloseHandle(sourceFile);
    });
}
