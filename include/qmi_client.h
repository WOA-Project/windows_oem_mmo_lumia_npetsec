//
// qmi_client.h
//
// QMI UIM client used by the SIM ICCID exports (qmi_client.cpp).
//

#ifndef NPETSEC_QMI_CLIENT_H
#define NPETSEC_QMI_CLIENT_H

#include "recovery_internal.h"
#include <windows.h>

namespace npetsec {

//
// QMI IDL service object layout (opaque to this recovery; consumed by
// qccium8994.dll).  The UIM v01 tables are generated into
// qmi_uim_service.cpp, extracted from the original image.
//

struct QmiIdlDescriptor {
    uint32_t size;
    const uint8_t *data;
};

struct QmiIdlServiceMessage {
    uint16_t message_id, type_id, max_length;
};

struct QmiIdlTypeTable {
    uint16_t type_count, message_count;
    uint8_t reference_count;
    const QmiIdlDescriptor *types;
    const QmiIdlDescriptor *messages;
    const QmiIdlTypeTable *const *references;
    const void *ranges;
};

struct QmiIdlService {
    uint32_t library_version, idl_version, service_id, max_length;
    uint16_t message_count[3];
    const QmiIdlServiceMessage *messages[3];
    const QmiIdlTypeTable *types;
    uint32_t minor_version;
    QmiIdlService *parent;
};

void *uim_get_service_object(int32_t major, int32_t minor, int32_t tool);

//
// QCDK user-mode OS parameters (qmi_cci_os_signal_type; native layout).
//

struct QmiOsParams {
    HANDLE event;
    BOOLEAN timed_out;
};

typedef void *QmiClientHandle;
typedef void (__cdecl *QmiIndicationCallback)(QmiClientHandle client, uint32_t message_id, void *wire,
                                              uint32_t wire_length, void *context);
typedef void (__cdecl *QmiErrorCallback)(QmiClientHandle client, int32_t error, void *context);

//
// The seven qmi_client_* functions imported statically from qccium8994.dll,
// as in the original.  qmi_bind stores them here so that host tests can
// install scripted functions instead.  The service wait goes through the table too.
//

struct QmiApi {
    int32_t (__cdecl *notifier_init)(void *service, QmiOsParams *os_params, QmiClientHandle *notifier);
    int32_t (__cdecl *get_service_list)(void *service, void *list, uint32_t *entries, uint32_t *services);
    int32_t (__cdecl *init)(void *info, void *service, QmiIndicationCallback indication, void *context,
                            QmiOsParams *os_params, QmiClientHandle *client);
    int32_t (__cdecl *register_error_cb)(QmiClientHandle client, QmiErrorCallback callback, void *context);
    int32_t (__cdecl *send_msg_sync)(QmiClientHandle client, uint32_t message_id, void *request,
                                     uint32_t request_length, void *response, uint32_t response_length,
                                     uint32_t timeout);
    int32_t (__cdecl *message_decode)(QmiClientHandle client, uint32_t message_type, uint32_t message_id,
                                      const void *wire, uint32_t wire_length, void *output,
                                      uint32_t output_length);
    int32_t (__cdecl *release)(QmiClientHandle client);
    decltype(&WaitForSingleObject) wait;
};

extern QmiApi qmi_api;
void qmi_bind();

//
// QmiC (original 0x42fbc/0x42f50): QMI UIM client.  {vtable, indication
// mask 1, LogContext "QmiC", API wrapper, service object, client handle,
// listener}.  The listener receives card-status indications and errors;
// the ICCID reader never sets one.
//

#define QMI_UIM_REGISTER_INDICATION 0x2e
#define QMI_UIM_GET_CARD_STATUS 0x2f
#define QMI_UIM_READ_TRANSPARENT 0x20
#define QMI_UIM_STATUS_CHANGE_IND 0x32
#define QMI_TIMEOUT_MS 3000

struct QmiClient {
    uint32_t indication_mask;
    LogContext log;
    void *service;
    QmiClientHandle client;
    void *listener;
    QmiClient();
    ~QmiClient();
};

void qmi_connect(QmiClient *self);
void qmi_release_client(QmiClient *self);
void qmi_send_sync(QmiClient *self, uint32_t message_id, void *request, uint32_t request_length,
                   void *response, uint32_t response_length);
void qmi_check_response(QmiClient *self, const void *response, const char *name);
void qmi_get_card_status(QmiClient *self, void *card_status);
void qmi_read_transparent(QmiClient *self, uint32_t session_type, const void *path, uint32_t path_length,
                          uint16_t file_id, void *data, uint32_t *length);

}

#endif
