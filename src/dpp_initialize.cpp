//
// DPP initial population: recursive copy of a directory tree into the DPP.
//
// This is slot 0x1c of the DPP object vtable (0x100722e4); the object is
// {vtable, LogContext "Dpp", borrowed channel}.  The original only logs
// progress ("Copying file %s -> %s", "Pushing directory '%s'", "Copied a
// total of %d files."); this logger is compiled out here.
//

#include "dpp_initialize.h"
#include "dpp_internal.h"
#include "driver_api.h"
#include "lifecycle_internal.h"
#include <list>
#include <mbstring.h>
#include <memory>
#include <stdio.h>
#include <string.h>
#include <vector>

namespace npetsec {

DppInitializeApi dpp_initialize_api = {FindFirstFileA, FindNextFileA, FindClose};

#define DPP_TARGET_ROOT "C:\\DPP"
#define DPP_TARGET_ROOT_LOWER "c:\\dpp"
#define DPP_PATH_CAPACITY 0x104

//
// Original 0x11dc4: copy one host file into the DPP item at the path that
// follows "C:\DPP" in target.
//
// The read and the target checks run under catch(...) and report
// DppCopyFailed.  The DPP size query is the existence probe: when it
// succeeds the item is left untouched (DppCopyAlreadyPresent); when it throws,
// the item is written with a replace write (raw DPP write, no item policy).
// A failed write is again swallowed as DppCopyFailed.  The read count is
// not checked against ReadFile's result, only against the file size; its
// checked-image initial value is 0xCCCCCCCC.
//
DppCopyResult dpp_copy_file(Channel *channel, const char *source, const char *target)
{
    std::unique_ptr<unsigned char[]> data;
    DWORD size = 0;

    try {
        HANDLE file = driver_api.create_file(source, GENERIC_READ, 0, 0, OPEN_EXISTING,
                                             FILE_ATTRIBUTE_NORMAL, 0);

        if (file == INVALID_HANDLE_VALUE) {
            throw Error(20002, "File open failure.");
        }

        size = driver_api.file_size(file, 0);
        data.reset(new unsigned char[size]);

        DWORD transferred = 0xcccccccc;
        driver_api.read_file(file, data.get(), size, &transferred, 0);
        driver_api.close(file);

        if (transferred != size) {
            throw Error(20002, "File read failure.");
        }

        if (strlen(target) <= strlen(DPP_TARGET_ROOT_LOWER)) {
            char text[400];
            sprintf_s(text, "DPP target path appears too short (%s)", target);
            throw Error(10001, text);
        }

        const char *relative = target + strlen(DPP_TARGET_ROOT_LOWER);

        if (*relative != '\\') {
            char text[400];
            sprintf_s(text, "DPP target directory not beginning with \\ (%s).", relative);
            throw Error(10001, text);
        }

        try {
            dpp_file_size(channel, relative);
            return DppCopyAlreadyPresent;
        } catch (...) {
            dpp_write(channel, relative, data.get(), size, DppWriteReplace);
            return DppCopyWritten;
        }
    } catch (...) {
        return DppCopyFailed;
    }
}

//
// Original 0x115ac: breadth-first walk of source_root, copying every file
// to the same relative path under "C:\DPP".
//
// The pending relative directories form a FIFO list seeded with "\"; each
// subdirectory (other than "." and "..") is appended as "<rel><name>\".
// Quirks kept from the original:
//  - a directory that cannot be enumerated ends the whole walk (it is not
//    skipped), still with success;
//  - a file already present in the DPP aborts with 20009, any other copy
//    failure with 20001 and the thread's last error; the open find handle
//    is not closed on these paths;
//  - the target buffer also receives each pushed subdirectory (only used
//    for the log line).
//
void dpp_copy_tree(Channel *channel, const char *source_root, uint32_t *copy_count)
{
    *copy_count = 0;

    std::vector<std::unique_ptr<char[]>> owned;
    std::list<const char *> pending;
    pending.push_back("\\");

    char source[DPP_PATH_CAPACITY];
    strcpy_s(source, DPP_PATH_CAPACITY, source_root);
    const size_t source_length = strlen(source);

    char target[DPP_PATH_CAPACITY];
    strcpy_s(target, DPP_PATH_CAPACITY, DPP_TARGET_ROOT);
    const size_t target_length = strlen(target);

    while (!pending.empty()) {
        const char *relative = pending.front();
        pending.pop_front();

        strcpy_s(source + source_length, DPP_PATH_CAPACITY - source_length, relative);
        const size_t pattern_length = strlen(source);
        strcpy_s(source + pattern_length, DPP_PATH_CAPACITY - pattern_length, "*");

        WIN32_FIND_DATAA entry;
        HANDLE find = dpp_initialize_api.find_first(source, &entry);

        if (find == INVALID_HANDLE_VALUE) {
            // "Unable to iterate directory '%s', assuming no content."
            break;
        }

        while (find != INVALID_HANDLE_VALUE) {
            if ((entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
                strcpy_s(source + source_length, DPP_PATH_CAPACITY - source_length, relative);
                size_t length = strlen(source);
                strcpy_s(source + length, DPP_PATH_CAPACITY - length, entry.cFileName);

                strcpy_s(target + target_length, DPP_PATH_CAPACITY - target_length, relative);
                length = strlen(target);
                strcpy_s(target + length, DPP_PATH_CAPACITY - length, entry.cFileName);

                const DppCopyResult result = dpp_copy_file(channel, source, target);

                if (result != DppCopyWritten) {
                    if (result == DppCopyAlreadyPresent) {
                        throw Error(20009, "DPP already has content, will not re-initialize.");
                    }

                    char text[100];
                    sprintf_s(text, "Unable to write file to DPP (%d).",
                              static_cast<int32_t>(driver_api.last_error()));
                    throw Error(20001, text);
                }

                ++*copy_count;
            } else if (_mbscmp(reinterpret_cast<const unsigned char *>(entry.cFileName),
                               reinterpret_cast<const unsigned char *>(".")) != 0 &&
                       _mbscmp(reinterpret_cast<const unsigned char *>(entry.cFileName),
                               reinterpret_cast<const unsigned char *>("..")) != 0) {
                // Original 0x4b9c wraps _mbscmp.
                size_t remaining = strlen(relative) + strlen(entry.cFileName) + 2;
                size_t offset = 0;
                owned.emplace_back(new char[remaining]);
                char *child = owned.back().get();

                strcpy_s(child + offset, remaining, relative);
                offset += strlen(relative);
                remaining -= strlen(relative);
                strcpy_s(child + offset, remaining, entry.cFileName);
                offset += strlen(entry.cFileName);
                remaining -= strlen(entry.cFileName);
                strcpy_s(child + offset, remaining, "\\");

                strcpy_s(target + target_length, DPP_PATH_CAPACITY - target_length, child);
                pending.push_back(child);
            }

            if (!dpp_initialize_api.find_next(find, &entry)) {
                dpp_initialize_api.find_close(find);
                find = INVALID_HANDLE_VALUE;
            }
        }
    }
}

}

using namespace npetsec;

//
// NPETSEC_DppInitialize (original 0x1b62c): populate the DPP from a host
// directory tree (CAM mask 0xc through the export authorization table).
//

extern "C" NPETSEC_STATUS NPETSEC_DppInitialize(const char *source_path, uint32_t *copy_count)
{
    return boundary([&]() {
        enter_export("NPETSEC_DppInitialize");

        if (!source_path) {
            throw Error(30002, "sourcePath is null.");
        }

        if (!copy_count) {
            throw Error(30002, "copyCount is null.");
        }

        LogContext context("Dpp");
        dpp_copy_tree(g_channel, source_path, copy_count);
    });
}
