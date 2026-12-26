//
// QcDiagDci / QcDiagCommand: the DiagCSI (\\.\DiagCSI) client.
//
// The DCI singleton opens the driver, registers a state-change event for
// the modem peripheral and runs a listener thread that tracks whether the
// modem is up.  Synchronous DIAG commands are refused while it is down.
//

#include "qc_diag.h"
#include <new>
#include <stdio.h>
#include <string.h>

namespace npetsec {

DciApi dci_api = {
    CreateFileW, CreateEventA, CreateThread, WaitForMultipleObjectsEx, ResetEvent
};

#define DCI_OPEN_ATTEMPTS 3
#define DCI_OPEN_RETRY_DELAY 243
#define DCI_IOCTL_RETRIES 3
#define DCI_IOCTL_RETRY_DELAY 168
#define DCI_LISTENER_STOP_TIMEOUT 60000
#define DCI_SINGLETON_READY_TIMEOUT 7000

#define DCI_WAIT_STATE_EVENT WAIT_OBJECT_0
#define DCI_WAIT_ABORT_EVENT (WAIT_OBJECT_0 + 1)

static Error dci_error(int32_t code, const char *format, uint32_t value)
{
    char message[160];
    sprintf_s(message, format, value);
    return Error(code, message);
}

//
// Original 0x3d518: DeviceIoControl with up to three retries (168 ms apart)
// while the driver reports ERROR_OPERATION_ABORTED.  Returns the number of
// bytes the driver produced.
//
DWORD dci_device_control(HANDLE device, DWORD code, LPVOID input, DWORD input_size,
                         LPVOID output, DWORD output_size)
{
    DWORD returned = 0;
    int32_t retries = DCI_IOCTL_RETRIES;

    for (;;) {
        returned = 0;

        if (driver_api.ioctl(device, code, input, input_size, output, output_size,
                             &returned, 0)) {
            return returned;
        }

        if (driver_api.last_error() != ERROR_OPERATION_ABORTED || retries == 0) {
            break;
        }

        LogContext log("QcDiag");
        driver_api.sleep(DCI_IOCTL_RETRY_DELAY);
        --retries;
    }

    throw dci_error(50003, "DCI Ioctl failed (%d).", driver_api.last_error());
}

//
// Original 0x3d4a4: synchronous commands need a running modem.
//
DWORD dci_device_control_sync(QcDiagDci *dci, DWORD code, LPVOID input, DWORD input_size,
                              LPVOID output, DWORD output_size)
{
    if (code == IOCTL_DIAG_CSI_SEND_SYNCH_COMMAND && dci->modem_ready == 0) {
        throw Error(50007, "Qc modem not ready, retry later.");
    }

    return dci_device_control(dci->device, code, input, input_size, output, output_size);
}

//
// Original 0x3d43c.
//
DWORD dci_transact(QcDiagDci *dci, LPVOID request, DWORD request_size, LPVOID reply,
                   DWORD capacity)
{
    if (capacity > QC_DIAG_MAX_RX_MESSAGE_SIZE) {
        throw dci_error(10001, "Inconsistent MaxRxMessageSize.", capacity);
    }

    return dci_device_control_sync(dci, IOCTL_DIAG_CSI_SEND_SYNCH_COMMAND, request, request_size,
                                   reply, capacity);
}

//
// Original 0x3db20: listener thread.  Wakes on the driver state event,
// queries the active peripherals and mirrors the modem bit into the
// modem-ready flag and manual-reset event.  A modem that comes back up
// triggers the registered SSM resynchronisation callback.
//
static DWORD WINAPI dci_listener_thread(LPVOID parameter)
{
    QcDiagDci *self = static_cast<QcDiagDci *>(parameter);
    HANDLE handles[2] = {self->notification_event, self->wake_event};

    for (;;) {
        DWORD wait = dci_api.wait_multiple(2, handles, FALSE, INFINITE, FALSE);

        if (wait == DCI_WAIT_ABORT_EVENT) {
            break;
        }

        if (wait != DCI_WAIT_STATE_EVENT) {
            driver_api.last_error();
            break;
        }

        USHORT peripherals;
        DWORD returned;

        if (!driver_api.ioctl(self->device, IOCTL_DIAG_CSI_QUERY_ACTIVE_PERIPHERALS, 0, 0,
                              &peripherals, sizeof(peripherals), &returned, 0)) {
            driver_api.last_error();
            break;
        }

        const uint32_t previous = self->modem_ready;
        self->modem_ready = (peripherals & DIAG_CSI_PERIPHERAL_MODEM) ? 1 : 0;

        if (previous == 0 && self->modem_ready != 0) {
            //
            // "Modem reboot occurred, syncinc SSM mode."
            //

            if (g_ssm_resync_callback) {
                g_ssm_resync_callback();
            }
        }

        if (self->modem_ready) {
            driver_api.set_event(self->completion_event);
        } else {
            dci_api.reset_event(self->completion_event);
        }
    }

    return 0;
}

//
// Releases everything a failed open attempt created (original catch
// funclet 0x3d978).
//
static void dci_cleanup(QcDiagDci *self)
{
    if (self->device != INVALID_HANDLE_VALUE) {
        if (!driver_api.close(self->device)) {
            driver_api.last_error();
        }

        self->device = INVALID_HANDLE_VALUE;
    }

    if (self->thread) {
        driver_api.set_event(self->wake_event);
        driver_api.wait(self->thread, DCI_LISTENER_STOP_TIMEOUT);
        driver_api.close(self->thread);
        self->thread = 0;
    }

    driver_api.close(self->wake_event);
    self->wake_event = 0;
    driver_api.close(self->completion_event);
    self->completion_event = 0;
    driver_api.close(self->notification_event);
    self->notification_event = 0;
}

//
// Original 0x3d6c8: QcDiagDci constructor.  Up to three attempts, 243 ms
// apart, to open the driver, create the events and listener thread and
// register for modem state notifications.
//
QcDiagDci *dci_construct(void *storage)
{
    QcDiagDci *self = new (storage) QcDiagDci();
    self->device = INVALID_HANDLE_VALUE;

    for (uint32_t attempt = 1;; ++attempt) {
        try {
            //
            // "Opening DCI driver, try %d."
            //

            self->device = dci_api.create_file(L"\\\\.\\DiagCSI", GENERIC_READ, FILE_SHARE_READ,
                                               0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);

            if (self->device == INVALID_HANDLE_VALUE) {
                throw dci_error(50003, "Unable to open Diag CSI driver (%d).",
                                driver_api.last_error());
            }

            self->notification_event = dci_api.create_event(0, FALSE, FALSE, 0);

            if (!self->notification_event) {
                throw dci_error(10001, "Unable to create state event (%d).",
                                driver_api.last_error());
            }

            self->wake_event = dci_api.create_event(0, FALSE, FALSE, 0);

            if (!self->wake_event) {
                throw dci_error(10001, "Unable to create listener abort event (%d).",
                                driver_api.last_error());
            }

            self->completion_event = dci_api.create_event(0, TRUE, FALSE, 0);

            if (!self->completion_event) {
                throw dci_error(10001, "Unable to create modem ready event (%d).",
                                driver_api.last_error());
            }

            self->thread = dci_api.create_thread(0, 0, dci_listener_thread, self, 0, 0);

            if (!self->thread) {
                throw dci_error(10001, "Unable to create thread (%d).",
                                driver_api.last_error());
            }

            DiagCsiNotifierInitParams params = {};
            params.DiagInstance = 1;
            params.StateNotify = self->notification_event;
            params.Peripherals = DIAG_CSI_PERIPHERAL_MODEM;
            params.PeripheralStates = DIAG_CSI_PERIPHERAL_STATES_ALL;
            params.Reserved = 0;
            dci_device_control(self->device, IOCTL_DIAG_CSI_NOTIFIER_INIT, &params, sizeof(params), 0, 0);

            //
            // "DCI interface ready."
            //

            return self;

        } catch (...) {
            dci_cleanup(self);

            if (attempt >= DCI_OPEN_ATTEMPTS) {
                throw;
            }
        }

        driver_api.sleep(DCI_OPEN_RETRY_DELAY);
    }
}

//
// Original 0x3dd30.
//
void dci_wait_completion(QcDiagDci *dci, DWORD timeout)
{
    const DWORD wait = driver_api.wait(dci->completion_event, timeout);

    if (wait != WAIT_OBJECT_0) {
        throw dci_error(50007, "QC modem did not become ready during wait timeout.", wait);
    }
}

//
// Original 0x3dd8c: lazily created singleton; a new instance waits up to
// seven seconds for the modem.
//
QcDiagDci *get_diag_listener()
{
    if (!g_diag_listener) {
        void *storage = operator new(0x20 > sizeof(QcDiagDci) ? 0x20 : sizeof(QcDiagDci));
        g_diag_listener = dci_construct(storage);
        dci_wait_completion(static_cast<QcDiagDci *>(g_diag_listener), DCI_SINGLETON_READY_TIMEOUT);
    }

    return static_cast<QcDiagDci *>(g_diag_listener);
}

//
// Original 0x3de78.
//
QcDiagCommand::QcDiagCommand() : log("QcDiagCommand"), dci(0)
{
    dci = get_diag_listener();
}

//
// Original 0x3de28: QcDiagCommand::Run.  Returns the reply length.
//
DWORD diag_command_run(QcDiagCommand *command, LPVOID request, DWORD request_size, LPVOID reply)
{
    //
    // "DiagCSI running synchronous command."
    //

    return dci_transact(command->dci, request, request_size, reply,
                        QC_DIAG_MAX_RX_MESSAGE_SIZE);
}

}

using namespace npetsec;

//
// Original 0x1f398.
//
extern "C" NPETSEC_STATUS NPETSEC_QcWaitForModemReady(uint32_t timeout)
{
    return boundary([&]() {
        enter_export("NPETSEC_QcWaitForModemReady");

        QcDiagDci *dci = get_diag_listener();
        dci_wait_completion(dci, timeout);
    });
}

//
// QcDiagReboot: DIAG_CONTROL_F (0x29) mode change.
//

namespace npetsec {

#define DIAG_CONTROL_F 0x29
#define DIAG_SUBSYS_CMD_F 0x4b
#define DIAG_SUBSYS_MODEM_RESET 0x25

//
// Original 0x3dfd4: the reply must echo the command code and the mode.
//
void diag_set_mode(QcDiagReboot *reboot, uint16_t mode)
{
    unsigned char request[3];
    unsigned char reply[QC_DIAG_MAX_RX_MESSAGE_SIZE];
    memset(reply, 0xcc, sizeof(reply));

    request[0] = DIAG_CONTROL_F;
    memcpy(request + 1, &mode, sizeof(mode));
    diag_command_run(&reboot->command, request, sizeof(request), reply);

    if (reply[0] != DIAG_CONTROL_F) {
        throw dci_error(10000, "Control mode request failed: %d.", reply[0]);
    }

    uint16_t reported;
    memcpy(&reported, reply + 1, sizeof(reported));

    if (reported != mode) {
        char message[160];
        sprintf_s(message, "Control mode request failed, modem returns mode %d although %d requested",
                  reported, mode);
        throw Error(10000, message);
    }
}

//
// Original 0x3dee8: modem reset through subsystem 0x25 (command 3); the
// reply must start with the subsystem command code 0x4b ('K').
//
void diag_reset_modem(QcDiagReboot *reboot)
{
    const unsigned char request[5] = {DIAG_SUBSYS_CMD_F, DIAG_SUBSYS_MODEM_RESET, 3, 0, 0};
    unsigned char reply[QC_DIAG_MAX_RX_MESSAGE_SIZE];
    memset(reply, 0xcc, sizeof(reply));

    diag_command_run(&reboot->command, const_cast<unsigned char *>(request), sizeof(request), reply);

    if (reply[0] != DIAG_SUBSYS_CMD_F) {
        throw Error(10000, "Unable to reboot device.");
    }
}

}

//
// Original 0x1faa8.
//
extern "C" NPETSEC_STATUS NPETSEC_QcModemModeSet(uint16_t mode)
{
    return boundary([&]() {
        enter_export("NPETSEC_QcModemModeSet");

        QcDiagReboot reboot;
        diag_set_mode(&reboot, mode);
    });
}
