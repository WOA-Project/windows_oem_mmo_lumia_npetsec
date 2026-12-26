//
// Remaining battery level.
//
// Original object 0xab80: heap-allocated 12-byte {vtable 0x1007253c,
// LogContext "Battery", channel}; virtual slot 1 (0x25a6c) reads the level
// through the first battery device interface using the standard battery
// class IOCTLs.  The library's security channel is stored but not used.
//

#include "platform_api.h"
#include <winioctl.h>
#include <batclass.h>
#include <memory>
#include <stdio.h>
#include <string.h>

namespace npetsec {

#define DESTRUCTOR_FLAG_DELETE              1
#define BATTERY_INFORMATION_BUFFER_SIZE     0x24

//
// GUID_DEVICE_BATTERY {72631e54-78a4-11d0-bcf7-00aa00b7b32a}, original
// 0x100721b0.
//
static const GUID battery_interface_guid = {
    0x72631e54, 0x78a4, 0x11d0, {0xbc, 0xf7, 0x00, 0xaa, 0x00, 0xb7, 0xb3, 0x2a}
};

struct Battery;

struct BatteryVtable {
    void (*destroy)(Battery *, uint32_t);
    uint32_t (*remaining_level)(Battery *);
};

struct Battery {
    const BatteryVtable *vtable;
    LogContext log;
    Channel *channel;

    Battery(const BatteryVtable *methods, Channel *transport)
        : vtable(methods), log("Battery"), channel(transport) {}
};

static void throw_last_error(const char *format)
{
    char message[100];

    sprintf_s(message, format, static_cast<int32_t>(platform_api.last_error()));
    throw Error(10001, message);
}

//
// Original 0x1010c: opens the interface, reads the tag, the static battery
// information and the current status, closing the handle before every
// failure's GetLastError.  The percentage keeps the original single-
// precision division and the +0.5 double rounding with an unsigned convert.
//
static uint32_t battery_query_device(Battery *, const wchar_t *device_path)
{
    HANDLE device = platform_api.create_file(device_path, GENERIC_READ | GENERIC_WRITE,
                                             FILE_SHARE_READ | FILE_SHARE_WRITE, 0,
                                             OPEN_EXISTING, 0, 0);
    if (device == INVALID_HANDLE_VALUE) {
        throw_last_error("Opening battery device failed: %d");
    }

    DWORD returned = 0;
    ULONG tag = 0;

    if (!platform_api.ioctl(device, IOCTL_BATTERY_QUERY_TAG, 0, 0, &tag, sizeof(tag),
                            &returned, 0)) {
        platform_api.close(device);
        throw_last_error("Querying battery tag failed: %d");
    }

    BATTERY_QUERY_INFORMATION query = {};
    query.BatteryTag = tag;
    query.InformationLevel = BatteryInformation;

    unsigned char information[BATTERY_INFORMATION_BUFFER_SIZE] = {};

    if (!platform_api.ioctl(device, IOCTL_BATTERY_QUERY_INFORMATION, &query, sizeof(query),
                            information, sizeof(information), &returned, 0)) {
        platform_api.close(device);
        throw_last_error("Querying battery information failed: %d");
    }

    BATTERY_WAIT_STATUS wait = {};
    wait.BatteryTag = tag;

    BATTERY_STATUS status = {};

    if (!platform_api.ioctl(device, IOCTL_BATTERY_QUERY_STATUS, &wait, sizeof(wait),
                            &status, sizeof(status), &returned, 0)) {
        platform_api.close(device);
        throw_last_error("Querying battery status failed: %d");
    }

    platform_api.close(device);

    BATTERY_INFORMATION battery;
    memcpy(&battery, information, sizeof(battery));

    if (battery.FullChargedCapacity == 0) {
        throw Error(10001, "Battery FullChargedCapacity is zero");
    }

    const float ratio = static_cast<float>(status.Capacity) /
                        static_cast<float>(battery.FullChargedCapacity);
    return static_cast<uint32_t>(static_cast<double>(ratio * 100.0f) + 0.5);
}

//
// Original 0xff58: sizes and reads the (all-devices) battery interface list
// and uses its first entry.
//
static uint32_t battery_query_first_device(Battery *self)
{
    GUID guid = battery_interface_guid;
    ULONG characters = 0;
    CONFIGRET result = platform_api.interface_list_size(&characters, &guid, 0,
                                                        CM_GET_DEVICE_INTERFACE_LIST_ALL_DEVICES);

    if (result != CR_SUCCESS) {
        char message[100];
        sprintf_s(message, "Failure to get device interface list size: %d",
                  static_cast<int32_t>(result));
        throw Error(10001, message);
    }

    const size_t bytes = characters < 0x80000000u ? characters * 2u : SIZE_MAX;
    std::unique_ptr<wchar_t[]> list(static_cast<wchar_t *>(operator new[](bytes)));

    result = platform_api.interface_list(&guid, 0, list.get(), characters,
                                         CM_GET_DEVICE_INTERFACE_LIST_ALL_DEVICES);

    if (result != CR_SUCCESS) {
        char message[100];
        sprintf_s(message, "Failure to get device interface list: %d",
                  static_cast<int32_t>(result));
        throw Error(10001, message);
    }

    if (list[0] == 0) {
        throw Error(10001, "Failure to find device to read battery information.");
    }

    return battery_query_device(self, list.get());
}

static void destroy_battery(Battery *self, uint32_t flags)
{
    self->~Battery();

    if (flags & DESTRUCTOR_FLAG_DELETE) {
        operator delete(self);
    }
}

//
// Original 0x25a6c (virtual slot 1).
//
static uint32_t battery_query(Battery *self)
{
    return battery_query_first_device(self);
}

static const BatteryVtable battery_methods = {destroy_battery, battery_query};

//
// Original 0x25f18.
//
static Battery *create_battery(Channel *channel)
{
    return new Battery(&battery_methods, channel);
}

}

using namespace npetsec;

extern "C" NPETSEC_STATUS NPETSEC_GetRemainingBatteryLevel(uint32_t *level)
{
    return boundary([&]() {
        enter_export("NPETSEC_GetRemainingBatteryLevel");
        if (!level) {
            throw Error(30002, "'level' is null.");
        }

        struct Owner {
            Battery *battery;
            ~Owner()
            {
                if (battery) {
                    battery->vtable->destroy(battery, DESTRUCTOR_FLAG_DELETE);
                }
            }
        } owner = {create_battery(g_channel)};

        *level = owner.battery->vtable->remaining_level(owner.battery);
    });
}
