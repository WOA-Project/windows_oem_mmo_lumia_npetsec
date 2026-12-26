//
// TrustZone key wrapping through the Qualcomm SCM device.
//
// Both requests are a 12- or 16-byte header followed by the plain key; the
// reply carries a status and the wrapped key, which is returned in a fresh
// new[] buffer owned by the caller.
//

#include "qc_tz.h"
#include "platform_api.h"
#include <winioctl.h>
#include <stdio.h>
#include <string.h>
#include <memory>

namespace npetsec {

//
// SCM device interface class (original data 0x100725cc).
//

static const GUID SCM_DEVICE_INTERFACE =
    {0x41c66d2a, 0xa9f1, 0x40ca, {0xa3, 0x29, 0xae, 0x09, 0x6c, 0x03, 0xee, 0x68}};

#define SCM_INTERFACE_LIST_CHARACTERS 0x104

//
// SCM driver key-wrapping IOCTLs (0xc3514098 / 0xc351409c).
//

#define FILE_DEVICE_SCM 0xc351u

#define IOCTL_SCM_WRAP_HDCP \
    CTL_CODE(FILE_DEVICE_SCM, 0x026, METHOD_BUFFERED, FILE_READ_ACCESS)

#define IOCTL_SCM_WRAP_OPM \
    CTL_CODE(FILE_DEVICE_SCM, 0x027, METHOD_BUFFERED, FILE_READ_ACCESS)

//
// HDCP request {0x101, data offset 12, length, data}; reply {?, status,
// data offset, wrapped length, ...}.
//

#define SCM_HDCP_REQUEST_ID 0x101
#define SCM_HDCP_REQUEST_HEADER 0xc
#define SCM_HDCP_REPLY_SLACK 0x10

//
// OPM request {0x20001, total length, data offset 16, length, data}; reply
// {?, ?, ?, wrapped length, wrapped data, ..., status in the last DWORD}.
//

#define SCM_OPM_REQUEST_ID 0x20001
#define SCM_OPM_HEADER 0x10
#define SCM_OPM_REPLY_STATUS 4

static uint32_t dword_at(const unsigned char *data, uint32_t offset)
{
    uint32_t value;

    memcpy(&value, data + offset, sizeof(value));
    return value;
}

static void put_dword(unsigned char *data, uint32_t offset, uint32_t value)
{
    memcpy(data + offset, &value, sizeof(value));
}

//
// Original 0x29980: open the first SCM device interface.  The interface
// list is read into a fixed 0x104-character buffer whatever size was
// reported (original).
//
QcTz::QcTz() : log("QcTz"), device(INVALID_HANDLE_VALUE)
{
    char message[100];
    GUID guid = SCM_DEVICE_INTERFACE;
    ULONG characters = 0;
    CONFIGRET result = platform_api.interface_list_size(&characters, &guid, 0,
                                                        CM_GET_DEVICE_INTERFACE_LIST_ALL_DEVICES);

    if (result != CR_SUCCESS) {
        sprintf_s(message, "Failed to enumerate SCM devices size: %lu", result);
        throw Error(20001, message);
    }

    if (characters == 0) {
        throw Error(20001, "Unable to find SCM device.");
    }

    wchar_t interfaces[SCM_INTERFACE_LIST_CHARACTERS];
    memset(interfaces, 0xcc, sizeof(interfaces));

    result = platform_api.interface_list(&guid, 0, interfaces, SCM_INTERFACE_LIST_CHARACTERS,
                                         CM_GET_DEVICE_INTERFACE_LIST_ALL_DEVICES);

    if (result != CR_SUCCESS) {
        sprintf_s(message, "Failed to enumerate SCM devices: %lu", result);
        throw Error(20001, message);
    }

    device = platform_api.create_file(interfaces, GENERIC_READ | GENERIC_WRITE, 0, 0, OPEN_EXISTING,
                                      0, 0);

    if (device == INVALID_HANDLE_VALUE) {
        sprintf_s(message, "Failed to open SCM device: %d", platform_api.last_error());
        throw Error(20001, message);
    }
}

//
// Original 0x2994c.
//
QcTz::~QcTz()
{
    platform_api.close(device);
    device = INVALID_HANDLE_VALUE;
}

//
// Original 0x29464: wrapped HDCP key size, the plain length plus 0x32 and
// the padding of (length + 0x21) to 16 bytes.
//
static uint32_t tz_wrapped_hdcp_size(QcTz *, uint32_t length)
{
    const uint32_t remainder = (length + 0x21) % 16;
    const uint32_t padding = remainder ? 16 - remainder : 0;

    return length + 0x32 + padding;
}

//
// Original 0x296fc: wrap an HDCP key.
//
unsigned char *tz_wrap_hdcp_key(QcTz *tz, const void *data, uint32_t length, uint32_t *wrapped_length)
{
    char message[100];
    const uint32_t request_size = length + SCM_HDCP_REQUEST_HEADER;
    std::unique_ptr<unsigned char[]> request(new unsigned char[request_size]);

    *wrapped_length = tz_wrapped_hdcp_size(tz, length);
    const uint32_t reply_size = *wrapped_length + SCM_HDCP_REPLY_SLACK;
    std::unique_ptr<unsigned char[]> reply(new unsigned char[reply_size]);

    memset(request.get(), 0, request_size);
    put_dword(request.get(), 0, SCM_HDCP_REQUEST_ID);
    put_dword(request.get(), 4, SCM_HDCP_REQUEST_HEADER);
    put_dword(request.get(), 8, length);
    memcpy_s(request.get() + SCM_HDCP_REQUEST_HEADER, length, data, length);

    DWORD returned = 0;

    if (!platform_api.ioctl(tz->device, IOCTL_SCM_WRAP_HDCP, request.get(), request_size, reply.get(),
                            reply_size, &returned, 0)) {
        sprintf_s(message, "Unable to encrypt HDCP data: %d", platform_api.last_error());
        throw Error(20001, message);
    }

    if (dword_at(reply.get(), 4) != 0) {
        sprintf_s(message, "HDCP data encryption returned error: %d",
                  static_cast<int32_t>(dword_at(reply.get(), 4)));
        throw Error(20001, message);
    }

    if (dword_at(reply.get(), 0xc) != *wrapped_length) {
        sprintf_s(message, "Unexpected result buffer size: %d",
                  static_cast<int32_t>(dword_at(reply.get(), 0xc)));
        throw Error(20001, message);
    }

    unsigned char *wrapped = new unsigned char[*wrapped_length];
    memcpy_s(wrapped, *wrapped_length, reply.get() + dword_at(reply.get(), 8), *wrapped_length);

    return wrapped;
}

//
// Original 0x294cc: wrap the OPM private key.  The plain request is
// zeroed again before either error is thrown.
//
unsigned char *tz_wrap_opm_key(QcTz *tz, const void *data, uint32_t length, uint32_t *wrapped_length)
{
    char message[100];
    const uint32_t request_size = length + SCM_OPM_HEADER;
    std::unique_ptr<unsigned char[]> request(new unsigned char[request_size]);

    memset(request.get(), 0, request_size);

    const uint32_t reply_size = request_size + SCM_OPM_REPLY_STATUS;
    std::unique_ptr<unsigned char[]> reply(new unsigned char[reply_size]);
    memset(reply.get(), 0, reply_size);

    put_dword(request.get(), 0, SCM_OPM_REQUEST_ID);
    put_dword(request.get(), 0xc, length);
    put_dword(request.get(), 8, SCM_OPM_HEADER);
    put_dword(request.get(), 4, SCM_OPM_HEADER + length);
    memcpy_s(request.get() + SCM_OPM_HEADER, length, data, length);

    DWORD returned = 0;

    if (!platform_api.ioctl(tz->device, IOCTL_SCM_WRAP_OPM, request.get(), request_size, reply.get(),
                            reply_size, &returned, 0)) {
        memset(request.get(), 0, request_size);
        sprintf_s(message, "Unable to encrypt OPM data: %d", platform_api.last_error());
        throw Error(20001, message);
    }

    const uint32_t status = dword_at(reply.get(), SCM_OPM_HEADER + length);

    if (status != 0) {
        memset(request.get(), 0, request_size);
        sprintf_s(message, "Unable to encrypt OPM data, TZ error: %d", static_cast<int32_t>(status));
        throw Error(20001, message);
    }

    *wrapped_length = dword_at(reply.get(), 0xc);
    unsigned char *wrapped = new unsigned char[*wrapped_length];
    memcpy_s(wrapped, *wrapped_length, reply.get() + SCM_OPM_HEADER, dword_at(reply.get(), 0xc));

    return wrapped;
}

}
