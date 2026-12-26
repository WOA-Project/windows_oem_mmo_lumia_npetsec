//
// QMI UIM client (original 0x42xxx..0x43290).
//
// The original links qccium8994.dll statically; its thin wrappers at
// 0x43070..0x43226 forward one to one to the qmi_client_* imports.  The DLL
// imports the same functions (NPETSEC_STATIC_IMPORTS) and qmi_bind stores
// them in qmi_api; host tests are built without the import library and
// install scripted functions there instead.
//

#include "qmi_client.h"
#include <stdio.h>
#include <string.h>
#include <vector>

namespace npetsec {

#define QMI_IDL_INDICATION              2
#define QMI_SERVICE_INFO_SIZE           0x14
#define QMI_CARD_STATUS_RESPONSE_SIZE   0x510
#define QMI_CARD_STATUS_SIZE            0x4f4
#define QMI_STATUS_INDICATION_SIZE      0x4f8

//
// UIM service object version requested from the IDL tables
// (uim_get_service_object_internal_v01(1, 0x13, 4)).
//

#define QMI_UIM_IDL_MAJOR               1
#define QMI_UIM_IDL_MINOR               0x13
#define QMI_UIM_IDL_TOOL                4

//
// qmi_response_type {result, error} leads every response; a "valid" byte
// follows each optional TLV.
//

#define QMI_RESPONSE_TLV_VALID          8
#define QMI_CARD_STATUS_DATA            0x0c
#define QMI_REGISTER_MASK               0x0c

//
// READ_TRANSPARENT request and response layout.
//

#define QMI_READ_REQUEST_SIZE           0x4c
#define QMI_READ_REQ_FILE_ID            0x28
#define QMI_READ_REQ_PATH_LENGTH        0x2c
#define QMI_READ_REQ_PATH               0x30
#define QMI_READ_REQ_PATH_SIZE          10
#define QMI_READ_RESPONSE_SIZE          0x101c
#define QMI_READ_RSP_VALID              0x0b
#define QMI_READ_RSP_LENGTH             0x0c
#define QMI_READ_RSP_DATA               0x10

#define QMI_ERROR_HEAP                  0x73

#ifdef NPETSEC_STATIC_IMPORTS

//
// Imported from qccium8994.dll (defs\qccium8994.def).
//

extern "C" {
__declspec(dllimport) int32_t __cdecl qmi_client_notifier_init(void *service, QmiOsParams *os_params,
                                                               QmiClientHandle *notifier);
__declspec(dllimport) int32_t __cdecl qmi_client_get_service_list(void *service, void *list, uint32_t *entries,
                                                                  uint32_t *services);
__declspec(dllimport) int32_t __cdecl qmi_client_init(void *info, void *service, QmiIndicationCallback indication,
                                                      void *context, QmiOsParams *os_params,
                                                      QmiClientHandle *client);
__declspec(dllimport) int32_t __cdecl qmi_client_register_error_cb(QmiClientHandle client,
                                                                   QmiErrorCallback callback, void *context);
__declspec(dllimport) int32_t __cdecl qmi_client_send_msg_sync(QmiClientHandle client, uint32_t message_id,
                                                               void *request, uint32_t request_length,
                                                               void *response, uint32_t response_length,
                                                               uint32_t timeout);
__declspec(dllimport) int32_t __cdecl qmi_client_message_decode(QmiClientHandle client, uint32_t message_type,
                                                                uint32_t message_id, const void *wire,
                                                                uint32_t wire_length, void *output,
                                                                uint32_t output_length);
__declspec(dllimport) int32_t __cdecl qmi_client_release(QmiClientHandle client);
}

#endif

QmiApi qmi_api = {};

void qmi_bind()
{
    if (qmi_api.send_msg_sync) {
        return;
    }

#ifdef NPETSEC_STATIC_IMPORTS
    qmi_api.notifier_init = qmi_client_notifier_init;
    qmi_api.get_service_list = qmi_client_get_service_list;
    qmi_api.init = qmi_client_init;
    qmi_api.register_error_cb = qmi_client_register_error_cb;
    qmi_api.message_decode = qmi_client_message_decode;
    qmi_api.release = qmi_client_release;
    qmi_api.wait = WaitForSingleObject;
    qmi_api.send_msg_sync = qmi_client_send_msg_sync;
#else
    throw Error(10000, "No qmi_client functions installed.");
#endif
}

//
// Card-status listener interface (vtable at listener+0: status, error).
//
struct QmiListener {
    virtual void card_status(const void *status) = 0;
    virtual void error(int32_t code) = 0;
};

static Error qmi_error(const char *format, int32_t value, const char *text)
{
    char message[200];
    sprintf_s(message, format, value, text);
    return Error(10000, message);
}

//
// Original 0xc1d0: a nonzero qmi_client_* result is 10000.
//
static void check_qmi_result(int32_t result, const char *text)
{
    if (result != 0) {
        throw qmi_error("Qmi Error: %d: %s", result, text);
    }
}

//
// Original 0x42508: decode an indication into the caller's structure.
//
static void qmi_decode_indication(QmiClient *, QmiClientHandle client, uint32_t message_id, const void *wire,
                                  uint32_t wire_length, void *output, uint32_t output_length)
{
    check_qmi_result(qmi_api.message_decode(client,
                                            QMI_IDL_INDICATION,
                                            message_id,
                                            wire,
                                            wire_length,
                                            output,
                                            output_length),
                     "Message decode failed.");
}

//
// Original 0x4203c / 0x42190: error callback; forwarded to the listener
// (none for the ICCID reader).  The trampoline swallows Error ("Error
// callback failed.").
//
static void __cdecl qmi_error_callback(QmiClientHandle, int32_t error, void *context)
{
    QmiClient *self = static_cast<QmiClient *>(context);

    if (!self) {
        return;
    }

    try {
        if (self->listener) {
            static_cast<QmiListener *>(self->listener)->error(error);
        }
    } catch (const Error &) {
    }
}

//
// Original 0x42070 / 0x42120 / 0x42218: indication callback.  Card status
// changes (0x32) are decoded and forwarded to the listener; other messages
// are only logged ("Unsupported indication msgId: %d.").  The trampoline
// swallows Error ("Indication callback failed.").
//
static void __cdecl qmi_indication_callback(QmiClientHandle client, uint32_t message_id, void *wire,
                                            uint32_t wire_length, void *context)
{
    QmiClient *self = static_cast<QmiClient *>(context);

    if (!self) {
        return;
    }

    try {
        if (message_id != QMI_UIM_STATUS_CHANGE_IND || !self->listener) {
            return;
        }

        unsigned char status[QMI_STATUS_INDICATION_SIZE] = {};

        qmi_decode_indication(self, client, QMI_UIM_STATUS_CHANGE_IND, wire, wire_length, status, sizeof(status));

        if (status[0]) {
            static_cast<QmiListener *>(self->listener)->card_status(status + 4);
        }
    } catch (const Error &) {
    }
}

QmiClient::QmiClient()
    : indication_mask(1),
      log("QmiC"),
      service(uim_get_service_object(QMI_UIM_IDL_MAJOR, QMI_UIM_IDL_MINOR, QMI_UIM_IDL_TOOL)),
      client(0),
      listener(0)
{
}

QmiClient::~QmiClient()
{
    qmi_release_client(this);
}

//
// Original 0x428cc / 0x42958: wait (3 s) for the UIM service through a
// notifier client, then release the notifier (its result is ignored; a
// failed wait leaks it, as in the original).
//
static void qmi_wait_for_service(QmiClient *self)
{
    QmiOsParams os_params = {};
    QmiClientHandle notifier = 0;

    check_qmi_result(qmi_api.notifier_init(self->service, &os_params, &notifier), "Notifier initialization failed.");

    const DWORD wait = qmi_api.wait(os_params.event, QMI_TIMEOUT_MS);

    if (wait != 0) {
        char message[100];
        sprintf_s(message, "Service wait failed (%d)", static_cast<int32_t>(wait));
        throw Error(10000, message);
    }

    qmi_api.release(notifier);
}

//
// Original 0x426e8.
//
static void qmi_free_service_list(QmiClient *, void **list)
{
    if (*list) {
        HeapFree(GetProcessHeap(), 0, *list);
        *list = 0;
    }
}

//
// Original 0x42734: service list, grown until every service fits.
//
static void *qmi_get_service_list(QmiClient *self)
{
    void *list = 0;
    uint32_t capacity = 1;

    for (;;) {
        list = HeapAlloc(GetProcessHeap(), 0, capacity * QMI_SERVICE_INFO_SIZE);

        if (!list) {
            throw Error(QMI_ERROR_HEAP, "Qmi memory allocation failed.");
        }

        uint32_t entries = capacity;
        uint32_t services = 0;
        const int32_t result = qmi_api.get_service_list(self->service, list, &entries, &services);

        if (result != 0) {
            qmi_free_service_list(self, &list);
            char message[100];
            sprintf_s(message, "Service listing failed (%d).", result);
            throw Error(10000, message);
        }

        if (entries < services) {
            qmi_free_service_list(self, &list);
            capacity = services;
        }

        if (services <= entries) {
            return list;
        }
    }
}

//
// Original 0x42664: client on the first listed service.
//
static void qmi_init_client(QmiClient *self, void *list)
{
    if (self->client) {
        throw Error(10001, "Service already initialized.");
    }

    check_qmi_result(qmi_api.init(list, self->service, qmi_indication_callback, self, 0, &self->client),
                     "Service initialization failed.");
}

//
// Original 0x42850.
//
static void qmi_connect_service(QmiClient *self)
{
    void *list = qmi_get_service_list(self);

    qmi_init_client(self, list);
    qmi_free_service_list(self, &list);
}

//
// Original 0x42440: register for card status indications (0x2e); the
// response must echo the requested mask.
//
static void qmi_register_indications(QmiClient *self)
{
    uint32_t request = self->indication_mask;
    unsigned char response[0x10] = {};

    qmi_send_sync(self, QMI_UIM_REGISTER_INDICATION, &request, sizeof(request), response, sizeof(response));
    qmi_check_response(self, response, "Register card status change indication");

    uint32_t mask;
    memcpy(&mask, response + QMI_REGISTER_MASK, sizeof(mask));

    if (response[QMI_RESPONSE_TLV_VALID] == 0 || (mask & self->indication_mask) != self->indication_mask) {
        throw Error(10000, "Invalid cart status change indication.");
    }
}

//
// Original 0x42830.
//
static void qmi_register_error_callback(QmiClient *self)
{
    check_qmi_result(qmi_api.register_error_cb(self->client, qmi_error_callback, self),
                     "Error callback registration failed.");

    qmi_register_indications(self);
}

//
// Original 0x42ef0: connect once.
//
void qmi_connect(QmiClient *self)
{
    if (self->client == 0) {
        qmi_bind();
        qmi_wait_for_service(self);
        qmi_connect_service(self);
        qmi_register_error_callback(self);
    }
}

//
// Original 0x42b20: release the client.
//
void qmi_release_client(QmiClient *self)
{
    if (self->client) {
        qmi_api.release(self->client);
        self->client = 0;
    }
}

//
// Original 0x425bc: synchronous request with the 3 s timeout.
//
void qmi_send_sync(QmiClient *self, uint32_t message_id, void *request, uint32_t request_length,
                   void *response, uint32_t response_length)
{
    check_qmi_result(qmi_api.send_msg_sync(self->client,
                                           message_id,
                                           request,
                                           request_length,
                                           response,
                                           response_length,
                                           QMI_TIMEOUT_MS),
                     "Request send failed.");
}

//
// Original 0x42560: qmi_response_type {result, error}; only a nonzero
// result with a nonzero error code fails.
//
void qmi_check_response(QmiClient *, const void *response, const char *name)
{
    uint32_t result[2];

    memcpy(result, response, sizeof(result));

    if (result[0] != 0 && result[1] != 0) {
        throw qmi_error("Qmi error: (%d): %s", static_cast<int32_t>(result[1]), name);
    }
}

//
// Original 0x42e10: card status (0x2f); copies the 0x4f4-byte
// uim_card_status_type.
//
void qmi_get_card_status(QmiClient *self, void *card_status)
{
    unsigned char response[QMI_CARD_STATUS_RESPONSE_SIZE] = {};

    qmi_send_sync(self, QMI_UIM_GET_CARD_STATUS, 0, 0, response, sizeof(response));
    qmi_check_response(self, response, "Read card status");

    if (response[QMI_RESPONSE_TLV_VALID] == 0) {
        throw Error(20002, "Qmi Read card status not valid.");
    }

    memcpy_s(card_status, QMI_CARD_STATUS_SIZE, response + QMI_CARD_STATUS_DATA, QMI_CARD_STATUS_SIZE);
}

//
// Original 0x42b58 (with 0x42428/0x423f4/0x423bc): read a transparent EF.
// Request layout: session type at 0, file id at 0x28, path length at 0x2c,
// path at 0x30 (10 bytes), offset/length 0 (whole file).  Response: read
// result valid at 0xb, content length at 0xc, content at 0x10; at most
// *length bytes are copied and *length is updated.
//
void qmi_read_transparent(QmiClient *self, uint32_t session_type, const void *path, uint32_t path_length,
                          uint16_t file_id, void *data, uint32_t *length)
{
    unsigned char request[QMI_READ_REQUEST_SIZE] = {};
    std::vector<unsigned char> buffer(QMI_READ_RESPONSE_SIZE, 0);
    unsigned char *response = buffer.data();

    memcpy(request, &session_type, sizeof(session_type));
    memcpy(request + QMI_READ_REQ_FILE_ID, &file_id, sizeof(file_id));
    memcpy_s(request + QMI_READ_REQ_PATH, QMI_READ_REQ_PATH_SIZE, path, path_length);
    memcpy(request + QMI_READ_REQ_PATH_LENGTH, &path_length, sizeof(path_length));

    qmi_send_sync(self, QMI_UIM_READ_TRANSPARENT, request, sizeof(request), response, QMI_READ_RESPONSE_SIZE);
    qmi_check_response(self, response, "Read SIM file");

    if (response[QMI_READ_RSP_VALID] == 0) {
        throw Error(10000, "Read SIM file response not valid.");
    }

    uint32_t count;
    memcpy(&count, response + QMI_READ_RSP_LENGTH, sizeof(count));

    if (*length < count) {
        count = *length;
    }

    memcpy_s(data, *length, response + QMI_READ_RSP_DATA, count);
    *length = count;
}

}
