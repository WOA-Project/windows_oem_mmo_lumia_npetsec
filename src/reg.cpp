//
// Registry items written by the security driver (command 0x2d).
//
// Original object 0x797c/0x7bf0: {LogContext "Reg", borrowed channel}.
//
// The request is {DWORD type, DWORD data bytes, data} in a buffer three
// bytes longer than that (never written).  Items 0/1 carry raw bytes (types
// 0/1); items 2/3 carry UTF-8 text converted to UTF-16 (types 3/2: the
// original swaps them).  The conversion is given the input length as its
// output character count.
//

#include "recovery_internal.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <memory>

namespace npetsec {

namespace {

#define DRIVER_COMMAND_REGISTRY_WRITE 0x2d
#define REGISTRY_REQUEST_HEADER 8
#define REGISTRY_REQUEST_SLACK 3

struct Reg {
    LogContext log;
    Channel *channel;
    explicit Reg(Channel *transport) : log("Reg"), channel(transport) {}
};

Error reg_error(int32_t code, const char *format, uint32_t value)
{
    char message[160];
    sprintf_s(message, format, value);
    return Error(code, message);
}

void convert(unsigned char *request, const char *data, uint32_t length)
{
    if (!MultiByteToWideChar(CP_UTF8, 0, data, static_cast<int>(length),
                             reinterpret_cast<wchar_t *>(request + REGISTRY_REQUEST_HEADER),
                             static_cast<int>(length))) {
        throw reg_error(30002, "Unable to convert parameter data to wide chars: %d",
                        GetLastError());
    }
}

//
// Original 0x2ad88.
//
void reg_write_item(Reg *reg, int32_t item, const char *data, uint32_t length)
{
    const uint32_t size = (item >= 2 && item <= 3) ? length * 2 : length;
    const uint32_t request_size = size + REGISTRY_REQUEST_HEADER + REGISTRY_REQUEST_SLACK;
    std::unique_ptr<unsigned char[]> request(new unsigned char[request_size]);
    uint32_t type;
    memcpy(request.get() + 4, &size, sizeof(size));

    switch (item) {
    case 0:
    case 1:
        type = static_cast<uint32_t>(item);
        memcpy(request.get(), &type, sizeof(type));
        memcpy_s(request.get() + REGISTRY_REQUEST_HEADER, length, data, length);
        break;
    case 2:
    case 3:
        type = item == 2 ? 3 : 2;
        memcpy(request.get(), &type, sizeof(type));
        convert(request.get(), data, length);
        break;
    default:
        throw reg_error(30002, "Invalid registry item (%d) specified.", item);
    }

    //
    // "Writing item %d, %d bytes registry data."
    //

    reg->channel->vtable->execute(reg->channel, DRIVER_COMMAND_REGISTRY_WRITE, request.get(),
                                  request_size, 0, 0);
}

}

}

using namespace npetsec;

//
// Original 0x16bc8.
//
extern "C" NPETSEC_STATUS NPETSEC_RegItemValueWrite(int32_t item, const char *data, uint32_t length)
{
    return boundary([&]() {
        enter_export("NPETSEC_RegItemValueWrite");

        if (!data) {
            throw Error(30002, "data is null.");
        }

        Reg reg(g_channel);
        reg_write_item(&reg, item, data, length);
    });
}
