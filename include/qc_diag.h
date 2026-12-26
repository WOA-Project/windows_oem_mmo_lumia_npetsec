//
// qc_diag.h
//
// Qualcomm DIAG transport (DiagCSI) and the modem EFS2, NV, PRL and
// identity helpers built on it.
//

#ifndef NPETSEC_QC_DIAG_H
#define NPETSEC_QC_DIAG_H

#include "lifecycle_internal.h"
#include <winioctl.h>

//
// Qualcomm diagnostic (DIAG) transport through the DiagCSI driver and the
// EFS2 file-system subsystem built on top of it.
//
// Original classes (LogContext names): QcDiagDci, QcDiagCommand, QcDiagFs
// and the per-export Qc wrapper.
//

namespace npetsec {

//
// DiagCSI control codes (qcdiag_csiapi.h, FILE_DEVICE_UNKNOWN = 0x8009).
//

#define FILE_DEVICE_DIAG_CSI 0x8009u

#define IOCTL_DIAG_CSI_NOTIFIER_INIT \
    CTL_CODE(FILE_DEVICE_DIAG_CSI, 0x910, METHOD_BUFFERED, FILE_ANY_ACCESS)          // 0x80092440

#define IOCTL_DIAG_CSI_SEND_SYNCH_COMMAND \
    CTL_CODE(FILE_DEVICE_DIAG_CSI, 0x911, METHOD_BUFFERED, FILE_ANY_ACCESS)          // 0x80092444

#define IOCTL_DIAG_CSI_QUERY_ACTIVE_PERIPHERALS \
    CTL_CODE(FILE_DEVICE_DIAG_CSI, 0x912, METHOD_BUFFERED, FILE_ANY_ACCESS)          // 0x80092448

#define DIAG_CSI_PERIPHERAL_MODEM 0x2
#define DIAG_CSI_PERIPHERAL_STATES_ALL 0x7

//
// Largest reply accepted from the driver (QcDiagCommand::Run capacity).
//

#define QC_DIAG_MAX_RX_MESSAGE_SIZE 0x1820

//
// DIAGCSI_NOTIFIER_INIT_PARAMS in its natural layout.  The original 32-bit
// image sends 16 bytes; the ARM64 qcDiagCSI8994.sys peer requires exactly
// 24 bytes (HANDLE at +8, peripheral mask at +0x10, state mask at +0x12).
//

struct DiagCsiNotifierInitParams {
    ULONG DiagInstance;
    HANDLE StateNotify;
    USHORT Peripherals;
    USHORT PeripheralStates;
    ULONG Reserved;
};

#if defined(_WIN64)
static_assert(sizeof(DiagCsiNotifierInitParams) == 0x18, "ARM64 DiagCSI notifier packet");
#endif

//
// Imports used only by the DCI client; tests replace them.
//

struct DciApi {
    decltype(&CreateFileW) create_file;
    decltype(&CreateEventA) create_event;
    decltype(&CreateThread) create_thread;
    decltype(&WaitForMultipleObjectsEx) wait_multiple;
    decltype(&ResetEvent) reset_event;
};

extern DciApi dci_api;

//
// QcDiagDci singleton (original 0x20-byte object stored at 0x10085f9c).
//

struct QcDiagDci : DiagnosticPrefix {
    uint32_t modem_ready;
    QcDiagDci() : DiagnosticPrefix("QcDiagDci"), modem_ready(0) {}
};

QcDiagDci *dci_construct(void *storage);
QcDiagDci *get_diag_listener();
void dci_wait_completion(QcDiagDci *dci, DWORD timeout);
DWORD dci_device_control(HANDLE device, DWORD code, LPVOID input, DWORD input_size,
                         LPVOID output, DWORD output_size);
DWORD dci_device_control_sync(QcDiagDci *dci, DWORD code, LPVOID input, DWORD input_size,
                              LPVOID output, DWORD output_size);
DWORD dci_transact(QcDiagDci *dci, LPVOID request, DWORD request_size, LPVOID reply,
                   DWORD capacity);

//
// QcDiagCommand: {LogContext "QcDiagCommand", QcDiagDci *}.
//

struct QcDiagCommand {
    LogContext log;
    QcDiagDci *dci;
    QcDiagCommand();
};

DWORD diag_command_run(QcDiagCommand *command, LPVOID request, DWORD request_size, LPVOID reply);

//
// QcDiagFs: {QcDiagCommand, LogContext "QcDiagFs", negotiated window}.
//

struct QcDiagFs {
    QcDiagCommand command;
    LogContext log;
    uint32_t window;
    QcDiagFs();
};

void efs_hello(QcDiagFs *fs);
void efs_mkdir(QcDiagFs *fs, const char *path, uint16_t mode);
void efs_make_parents(QcDiagFs *fs, const char *path, uint16_t mode);
int32_t efs_open(QcDiagFs *fs, const char *path, uint32_t write, uint32_t mode);
void efs_close(QcDiagFs *fs, int32_t fd);
uint32_t efs_read(QcDiagFs *fs, int32_t fd, uint32_t offset, uint32_t count, void *data);
uint32_t efs_write(QcDiagFs *fs, int32_t fd, uint32_t offset, uint32_t count,
                   const void *data);
void efs_unlink(QcDiagFs *fs, const char *path);
void efs_stat(QcDiagFs *fs, const char *path, uint32_t *size);
void efs_put(QcDiagFs *fs, const char *path, const void *data, uint32_t size);
unsigned char *efs_get(QcDiagFs *fs, const char *path, uint32_t *size);
unsigned char *efs_read_file(QcDiagFs *fs, const char *path, uint32_t *size);
void efs_write_file(QcDiagFs *fs, const char *path, uint32_t mode, const void *data,
                    uint32_t size);
void efs_make_golden_copy(QcDiagFs *fs);

//
// QcDiagReboot: {QcDiagCommand, LogContext "QcDiagReboot"} (original 0x3e0f0).

struct QcDiagReboot {
    QcDiagCommand command;
    LogContext log;
    QcDiagReboot() : log("QcDiagReboot") {}
};

void diag_set_mode(QcDiagReboot *reboot, uint16_t mode);
void diag_reset_modem(QcDiagReboot *reboot);

// Modem file-system sync (subsystem 0x13 commands 0x30/0x31, originals
// 0x3e380/0x3e134/0x3fb3c).

int32_t efs_sync_start(QcDiagFs *fs, const char *path);
uint32_t efs_sync_status(QcDiagFs *fs, int32_t token, const char *path);
void efs_sync_root(QcDiagFs *fs);

// Qc: {LogContext "Qc", borrowed channel} built by every Qc* export.
//

//
// QcDiagNv: {QcDiagCommand, LogContext "QcDiagNv"} (original 0xa9cc/0xaa10).
//

struct QcDiagNv {
    QcDiagCommand command;
    LogContext log;
    QcDiagNv() : log("QcDiagNv") {}
};

void nv_read_item(QcDiagNv *nv, uint16_t item, uint16_t context, void *data);
void nv_write_item(QcDiagNv *nv, uint16_t item, uint16_t context, const void *data);

//
// IMEI reader (original 0xacbc/0xace8): {QcDiagCommand, 8 IMEI bytes}.
//

struct QcDiagImei {
    QcDiagCommand command;
    unsigned char imei[8];
};

void imei_read(QcDiagImei *reader, uint16_t context);
bool imei_matches(QcDiagImei *reader, const void *npc_value);
void imei_write(QcDiagImei *reader, uint16_t context);
void imei_set_value(QcDiagImei *reader, const void *npc_value);

//
// MEID reader (original 0xad00/0xad2c): {QcDiagNv, 7 MEID bytes}.
//

struct QcDiagMeid {
    QcDiagNv nv;
    unsigned char meid[7];
};

void meid_read(QcDiagMeid *reader);
bool meid_matches(QcDiagMeid *reader, const void *npc_value);
void meid_write(QcDiagMeid *reader);

struct Qc {
    LogContext log;
    Channel *channel;
    explicit Qc(Channel *transport) : log("Qc"), channel(transport) {}
};

void qc_delete_efs_file(Qc *qc, const char *path);
uint32_t qc_get_efs_file_size(Qc *qc, const char *path);
void qc_write_efs_item_file(Qc *qc, const char *path, const void *data, uint32_t size);
void qc_read_efs_item_file(Qc *qc, const char *path, void *data, uint32_t *size);
void qc_read_efs_file(Qc *qc, const char *path, void *data, uint32_t *size);
void qc_write_efs_file(Qc *qc, const char *path, const void *data, uint32_t size);
void qc_read_efs_data_file(Qc *qc, const char *path, void *data, uint32_t *size);
void qc_write_efs_data_file(Qc *qc, const char *path, const void *data, uint32_t size);
void qc_write_nv_item(Qc *qc, uint16_t item, uint16_t context, const void *data, uint32_t length);
void qc_spc_unlock(Qc *qc, const char *code);

}

#endif
