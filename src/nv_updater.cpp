//
// nv_updater.cpp
//
// NPETSEC_ExecuteNvUpdater: run one task of the NV updater service through
// its ncalrpc RPC interface (see src\nv_updater.idl).
//

#include "nv_updater_api.h"
#include <stdio.h>
#include <stdlib.h>

namespace npetsec {

NvUpdaterApi nv_updater_api = {
    RpcStringBindingComposeW,
    RpcBindingFromStringBindingW,
    RpcStringFreeW,
    RpcBindingFree,
    NvUpdaterOpnum5,
    NvUpdaterOpnum6,
};

//
// Original object 0x7a6c/0x7c38: {LogContext "NvUpdater", borrowed channel}.
//

struct NvUpdater {
    LogContext log;
    Channel *channel;
    explicit NvUpdater(Channel *transport) : log("NvUpdater"), channel(transport) {}
};

//
// The interface UUID doubles as the binding's object UUID; no network
// address or endpoint is given, so the endpoint mapper resolves it.
//

#define NV_UPDATER_OBJECT_UUID L"D22BCB3F-BB90-4131-834E-3FD1C9A8C3E7"
#define NV_UPDATER_PROTOCOL    L"ncalrpc"

enum NvUpdaterTask : int32_t {
    NvUpdaterTask0 = 0,     // opnum 5
    NvUpdaterTask1 = 1      // opnum 6
};

//
// The task switch of the original's __try block.  Kept out of line: the
// function holding the __try may not need C++ unwinding.
//

static __declspec(noinline) void dispatch_task(RPC_BINDING_HANDLE binding, int32_t task)
{
    switch (task) {
    case NvUpdaterTask0:
        nv_updater_api.task0(binding);
        break;

    case NvUpdaterTask1:
        nv_updater_api.task1(binding);
        break;

    default:
        char message[100];

        sprintf_s(message, "Unkown task for NvUpdater specified: %d", task);
        throw Error(30002, message);
    }
}

//
// Original scope 0x21a76..0x21abc with filter 0x44dd0 (returns 1): every
// exception raised there is handled, including the C++ exception of an
// unknown task, whose code (0xE06D7363) then becomes the reported RPC
// error.  The RPC status the stubs return is ignored.
//

static bool call_task(RPC_BINDING_HANDLE binding, int32_t task, DWORD *code)
{
    __try {
        dispatch_task(binding, task);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        *code = GetExceptionCode();
        return false;
    }

    return true;
}

//
// Original 0x219c0.  The binding string and binding are released only on
// success: an RPC failure (and an unknown task) throws past both, and a
// binding failure frees only the string (all as in the original).
//

static void nv_updater_run_task(NvUpdater *, int32_t task)
{
    char message[100];
    RPC_WSTR binding_string = 0;
    RPC_BINDING_HANDLE binding = 0;

    //
    // "Initializing RPC interface"
    //

    RPC_STATUS status = nv_updater_api.compose(
        reinterpret_cast<RPC_WSTR>(const_cast<wchar_t *>(NV_UPDATER_OBJECT_UUID)),
        reinterpret_cast<RPC_WSTR>(const_cast<wchar_t *>(NV_UPDATER_PROTOCOL)), 0, 0, 0,
        &binding_string);

    if (status != RPC_S_OK) {
        sprintf_s(message, "Unable to create RPC bind string: %d", status);
        throw Error(10001, message);
    }

    status = nv_updater_api.binding_from_string(binding_string, &binding);

    if (status != RPC_S_OK) {
        nv_updater_api.string_free(&binding_string);
        sprintf_s(message, "Unable to create RPC binding: %d", status);
        throw Error(10001, message);
    }

    DWORD code;

    if (!call_task(binding, task, &code)) {
        sprintf_s(message, "RPC call returned error: %d", static_cast<int32_t>(code));
        throw Error(20001, message);
    }

    nv_updater_api.string_free(&binding_string);
    nv_updater_api.binding_free(&binding);
}

}

//
// MIDL run-time allocator (originals 0x21b70 / 0x21b50).
//

extern "C" void *__RPC_USER MIDL_user_allocate(size_t size)
{
    return malloc(size);
}

extern "C" void __RPC_USER MIDL_user_free(void *pointer)
{
    free(pointer);
}

using namespace npetsec;

//
// NPETSEC_ExecuteNvUpdater (original 0x1562c).  Authorized in CAMs 1, 2, 4
// and 8 (policy mask 0xf).
//

extern "C" NPETSEC_STATUS NPETSEC_ExecuteNvUpdater(int32_t task)
{
    return boundary([&]() {
        enter_export("NPETSEC_ExecuteNvUpdater");

        NvUpdater updater(g_channel);
        nv_updater_run_task(&updater, task);
    });
}
