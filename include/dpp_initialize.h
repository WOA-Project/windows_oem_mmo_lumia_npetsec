//
// dpp_initialize.h
//
// Initial population of the DPP from a host directory tree
// (dpp_initialize.cpp).
//

#ifndef NPETSEC_DPP_INITIALIZE_H
#define NPETSEC_DPP_INITIALIZE_H

#include "recovery_internal.h"
#include <windows.h>

namespace npetsec {

//
// Directory enumeration imports used by the DPP initial copy.  Bound to the
// genuine imports; host tests replace them so no directory is ever walked.
// File reads go through driver_api (CreateFileA / GetFileSize / ReadFile).
//

struct DppInitializeApi {
    decltype(&FindFirstFileA) find_first;
    decltype(&FindNextFileA) find_next;
    decltype(&FindClose) find_close;
};

extern DppInitializeApi dpp_initialize_api;

//
// Result of copying one file into the DPP (original 0x11dc4).
//

enum DppCopyResult : int32_t {
    DppCopyWritten = 0,
    DppCopyAlreadyPresent = 1,
    DppCopyFailed = 2
};

DppCopyResult dpp_copy_file(Channel *channel, const char *source, const char *target);
void dpp_copy_tree(Channel *channel, const char *source_root, uint32_t *copy_count);

}

#endif
