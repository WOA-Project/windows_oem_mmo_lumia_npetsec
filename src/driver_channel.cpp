//
// driver_channel.cpp
//
// Win32 transport to the Nokia secure-service driver (\\.\NokiaSec).
//
// The channel object (original "DriverService", checked-image source name
// secservicewin32.cpp) owns the device handle and the security descriptor
// used for the cross-process "Global\SecDrvSvcLib" mutex that serializes
// every driver request. Library commands are small integers; the execute
// method translates them into DeviceIoControl codes through the table that
// was extracted from the original switch (driver_commands.inc).
//
// All Win32 calls go through driver_api so that host tests can replace them
// without opening a device.
//

#include "driver_api.h"

#include <assert.h>
#include <new>
#include <stdio.h>
#include <winioctl.h>

namespace npetsec {

//
// Device type of every secure-service IOCTL (all are METHOD_BUFFERED and
// FILE_ANY_ACCESS). The command table maps library commands to functions
// 0x901..0x963 of this device type.
//

#define FILE_DEVICE_NOKIA_SEC 0x9c41u

#define NOKIA_SEC_IOCTL(function) \
    CTL_CODE(FILE_DEVICE_NOKIA_SEC, function, METHOD_BUFFERED, FILE_ANY_ACCESS)

//
// Function 0x900 never appears in the command table; the original uses this
// code as the "unknown command" sentinel.
//

#define IOCTL_NOKIA_SEC_INVALID \
    CTL_CODE(FILE_DEVICE_NOKIA_SEC, 0x900, METHOD_BUFFERED, FILE_ANY_ACCESS)    // 0x9c412400

//
// Returns three 32-bit status words describing why the previous request
// failed (same IOCTL as library command 0x2b).
//

#define IOCTL_NOKIA_SEC_GET_FAILURE_DETAIL \
    CTL_CODE(FILE_DEVICE_NOKIA_SEC, 0x92c, METHOD_BUFFERED, FILE_ANY_ACCESS)    // 0x9c4124b0

//
// Open retry policy: only ERROR_FILE_NOT_FOUND (driver not started yet) is
// retried, 100 attempts with a 100 ms sleep between them.
//

#define DRIVER_OPEN_ATTEMPTS        100
#define DRIVER_OPEN_RETRY_DELAY_MS  100

//
// Failure-detail decoding (see channel_throw_error).
//

#define SEC_STATUS_NTSTATUS_ONLY    0xc000defau // word 0: no lower-layer detail
#define SEC_HAL_ERROR_MASK          0xffffff00u // word 1: HAL errors are 0xffffffXX
#define SEC_STATUS_BASE_NTSTATUS    100000
#define SEC_STATUS_BASE_HAL         1000
#define SEC_STATUS_BASE_ISSW_PA     60000

#define DESTRUCTOR_FLAG_DELETE      1

//
// Genuine imports by default; host tests swap individual entries.
//

DriverApi driver_api = {
    CreateMutexA,
    WaitForSingleObject,
    ReleaseMutex,
    CloseHandle,
    DeviceIoControl,
    CreateFileA,
    GetLastError,
    Sleep,
    ConvertStringSecurityDescriptorToSecurityDescriptorW,
    GetProcessHeap,
    HeapFree,
    SetEvent,
    GetFileSize,
    ReadFile,
    DeleteFileA,
    SetFilePointer
};

//
// The Channel base is the first member of DriverChannel (static_assert in
// driver_api.h), so the vtable callbacks can cast back to the full object.
//

static DriverChannel *AsDriverChannel(Channel *channel)
{
    return reinterpret_cast<DriverChannel *>(channel);
}

//
// Scalar deleting destructor slot of the channel vtable.
//

static void DestroyDriverChannel(Channel *channel, uint32_t flags)
{
    DriverChannel *self = AsDriverChannel(channel);

    self->~DriverChannel();

    if (flags & DESTRUCTOR_FLAG_DELETE) {
        operator delete(self);
    }
}

static const ChannelVtable DriverChannelMethods = {
    DestroyDriverChannel,   // destroy
    channel_open,           // initialize: open \\.\NokiaSec
    channel_close,           // close
    channel_execute            // execute
};

//
// DriverChannel constructor.
//
// Builds the security descriptor for the shared mutex: generic-all for
// Everyone (WD) and Anonymous (AN), with an untrusted (S-1-16-0) mandatory
// label and no-write-up policy so processes of any integrity level can open
// it. Throws Error(10001) if the SDDL conversion fails.
//

DriverChannel::DriverChannel()
    : base{&DriverChannelMethods},
      log("DriverService"),
      manager(0),
      service(0),
      device(INVALID_HANDLE_VALUE),
      flags(4),
      security{},
      descriptor(0)
{
    if (!driver_api.descriptor(L"D:(A;;GA;;;WD)(A;;GA;;;AN)S:(ML;;NW;;;S-1-16-0)",
                               SDDL_REVISION_1,
                               &descriptor,
                               0)) {
        char text[100];

        sprintf_s(text,
                  "Unable to create security descriptor: %d",
                  static_cast<int32_t>(driver_api.last_error()));

        throw Error(10001, text);
    }

    security.nLength = sizeof(security);
    security.lpSecurityDescriptor = descriptor;
    security.bInheritHandle = FALSE;
}

//
// DriverChannel destructor: closes the device and frees the descriptor that
// ConvertStringSecurityDescriptorToSecurityDescriptorW allocated.
//

DriverChannel::~DriverChannel()
{
    channel_close(&base);

    driver_api.heap_free(driver_api.process_heap(), 0, descriptor);
    descriptor = 0;
}

//
// create_driver_channel - allocate a DriverChannel (original 0x10032520).
//

Channel *create_driver_channel()
{
    DriverChannel *result = new DriverChannel;

    return result ? &result->base : 0;
}

//
// channel_open - open the driver device (original 0x10031220).
//
// Does nothing when the device is already open. ERROR_FILE_NOT_FOUND is
// retried (the driver may still be starting): after 100 failed attempts it
// throws Error(101). Any other open failure throws Error(102) immediately.
//

void channel_open(Channel *channel)
{
    DriverChannel *self = AsDriverChannel(channel);
    uint32_t attemptsLeft = DRIVER_OPEN_ATTEMPTS;

    while (self->device == INVALID_HANDLE_VALUE) {
        self->device = driver_api.create_file("\\\\.\\NokiaSec",
                                              GENERIC_READ,
                                              0,
                                              0,
                                              OPEN_EXISTING,
                                              FILE_ATTRIBUTE_NORMAL,
                                              0);

        if (self->device != INVALID_HANDLE_VALUE) {
            break;
        }

        uint32_t error = driver_api.last_error();

        if (error != ERROR_FILE_NOT_FOUND) {
            char text[100];

            sprintf_s(text, "Unable to create driver pipe: %d", static_cast<int32_t>(error));
            throw Error(102, text);
        }

        if (!--attemptsLeft) {
            throw Error(101, "Unable create pipe, because the security driver is not available. Retries exhausted.");
        }

        driver_api.sleep(DRIVER_OPEN_RETRY_DELAY_MS);
    }
}

//
// channel_close - close the driver device (original 0x1003230c).
//

void channel_close(Channel *channel)
{
    DriverChannel *self = AsDriverChannel(channel);

    if (self->device != INVALID_HANDLE_VALUE) {
        driver_api.close(self->device);
        self->device = INVALID_HANDLE_VALUE;
    }
}

//
// channel_throw_error - translate a failed request into an Error (original
// 0x100318cc). Always throws.
//
// The driver reports three status words for the last request:
//   detail[0] NTSTATUS of the request,
//   detail[1] secure HAL / ISSW (TrustZone secure-world service) status,
//   detail[2] PA (protected application) status.
// Values 0 and 1 in detail[1]/detail[2] mean "no error at that layer".
//
// Precedence and resulting status codes, as in the original:
//   detail[0] == 0xc000defa         -> 100000 + low 16 bits of detail[0]
//   detail[1] == 0xffffffXX (HAL)   -> 1000 + XX
//   detail[1] other error (ISSW)    -> 60000 + low 12 bits of detail[1]
//   detail[2] no error              -> 100000 + low 16 bits of detail[0]
//   detail[2] error (PA)            -> 60000 + low 12 bits of detail[2]
// NTSTATUS-derived errors carry an empty message.
//

void channel_throw_error(Channel *channel)
{
    uint32_t detail[3] = {};
    DWORD returned = 0;

    if (!driver_api.ioctl(AsDriverChannel(channel)->device,
                          IOCTL_NOKIA_SEC_GET_FAILURE_DETAIL,
                          0,
                          0,
                          detail,
                          sizeof(detail),
                          &returned,
                          0)) {
        throw Error(113, "Unable to request detailed failure code.");
    }

    if (detail[0] == SEC_STATUS_NTSTATUS_ONLY) {
        throw Error(static_cast<int32_t>((detail[0] & 0xffff) + SEC_STATUS_BASE_NTSTATUS), "");
    }

    char text[100];

    if (detail[1] != 0 && detail[1] != 1) {
        if ((detail[1] & SEC_HAL_ERROR_MASK) == SEC_HAL_ERROR_MASK) {
            sprintf_s(text, "Secure HAL layer error occurred (%8.8x)", detail[1]);
            throw Error(static_cast<int32_t>((detail[1] & 0xff) + SEC_STATUS_BASE_HAL), text);
        }

        sprintf_s(text, "Secure ISSW layer error occurred (%8.8x)", detail[1]);
        throw Error(static_cast<int32_t>((detail[1] & 0xfff) + SEC_STATUS_BASE_ISSW_PA), text);
    }

    if (detail[2] == 0 || detail[2] == 1) {
        throw Error(static_cast<int32_t>((detail[0] & 0xffff) + SEC_STATUS_BASE_NTSTATUS), "");
    }

    sprintf_s(text, "Secure PA layer error occurred (%8.8x)", detail[2]);
    throw Error(static_cast<int32_t>((detail[2] & 0xfff) + SEC_STATUS_BASE_ISSW_PA), text);
}

//
// channel_execute - execute a driver command (original 0x10031314).
//
// Serializes the request with the global mutex, maps the library command to
// its IOCTL and issues a synchronous DeviceIoControl.
//
// Preserved original defect: once the mutex is acquired, errors raised after
// a failed DeviceIoControl propagate without releasing or closing it. RAII
// cleanup is deliberately not added because it would change observable
// behavior. A failed wait closes the handle without releasing it.
//

void channel_execute(Channel *channel,
                     uint32_t command,
                     const void *input,
                     uint32_t input_size,
                     void *output,
                     uint32_t output_size)
{
    DriverChannel *self = AsDriverChannel(channel);

    if (self->device == INVALID_HANDLE_VALUE) {
        _wassert(L"mHandle != INVALID_HANDLE_VALUE", L"secservicewin32.cpp", 0x192);
    }

    HANDLE mutex = driver_api.create_mutex(&self->security, FALSE, "Global\\SecDrvSvcLib");

    if (!mutex) {
        throw Error(10001, "Unable to create synchronization mutex.");
    }

    //
    // An abandoned mutex still grants ownership; accept it like a normal
    // acquisition.
    //

    DWORD wait = driver_api.wait(mutex, INFINITE);

    if (wait != WAIT_OBJECT_0 && wait != WAIT_ABANDONED) {
        driver_api.close(mutex);
        throw Error(10001, "Unable to wait for mutex object.");
    }

    //
    // Library command -> IOCTL. The table is not a formula: several commands
    // map to non-sequential functions.
    //

    static const struct {
        uint32_t command;
        uint32_t ioctl;
    } mappings[] = {
#include "driver_commands.inc"
    };

    uint32_t ioctl = IOCTL_NOKIA_SEC_INVALID;

    for (const auto &mapping : mappings) {
        if (command == mapping.command) {
            ioctl = mapping.ioctl;
            break;
        }
    }

    if (ioctl == IOCTL_NOKIA_SEC_INVALID) {
        driver_api.release(mutex);
        driver_api.close(mutex);
        throw Error(10001, "Invalid driver op specified.");
    }

    DWORD returned = 0;

    if (!driver_api.ioctl(self->device,
                          ioctl,
                          const_cast<void *>(input),
                          input_size,
                          output,
                          output_size,
                          &returned,
                          0)) {
        //
        // The original queries GetLastError three times: once for its log
        // line, then once per comparison. Keep every call.
        //

        driver_api.last_error();

        if (driver_api.last_error() == ERROR_INSUFFICIENT_BUFFER) {
            throw Error(20010, "Insufficient buffer size for kernel op");
        }

        if (driver_api.last_error() == ERROR_TIMEOUT) {
            throw Error(20008, "Sec driver might not been initialized");
        }

        channel_throw_error(channel);
    }

    driver_api.release(mutex);
    driver_api.close(mutex);
}

} // namespace npetsec
