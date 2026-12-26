//
// nv_updater_api.h
//
// RPC runtime and NV updater client entry points used by
// NPETSEC_ExecuteNvUpdater (nv_updater.cpp).
//

#ifndef NPETSEC_NV_UPDATER_API_H
#define NPETSEC_NV_UPDATER_API_H

#include "recovery_internal.h"
#include "nv_updater.h"

namespace npetsec {

//
// RPC runtime and NV updater client calls used by NPETSEC_ExecuteNvUpdater.
// Production points at rpcrt4 and the MIDL-generated stubs
// (src\nv_updater_c.c); tests replace the whole table so that no RPC
// server is ever contacted.
//

struct NvUpdaterApi {
    decltype(&RpcStringBindingComposeW) compose;
    decltype(&RpcBindingFromStringBindingW) binding_from_string;
    decltype(&RpcStringFreeW) string_free;
    decltype(&RpcBindingFree) binding_free;
    decltype(&NvUpdaterOpnum5) task0;
    decltype(&NvUpdaterOpnum6) task1;
};

extern NvUpdaterApi nv_updater_api;

}

#endif
