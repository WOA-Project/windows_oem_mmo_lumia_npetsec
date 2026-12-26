//
// diagnostic_teardown.cpp
//
// Scalar deleting destructor of the diagnostic listener singleton prefix.
//

#include "lifecycle_internal.h"

#include <new>

namespace npetsec {

//
// How long the destructor waits for the listener thread after waking it.
//

#define LISTENER_STOP_TIMEOUT_MS 60000

//
// Bit 0 of the MSVC scalar-deleting-destructor flags: free the storage too.
//

#define DESTRUCTOR_FLAG_DELETE 1

//
// diag_listener_delete - DiagnosticPrefix scalar deleting destructor
// (original 0x1000b0a0).
//
// Closes the device, wakes the listener thread and waits up to 60 s for it
// to exit, then closes the thread and the three events in the original
// order and destroys the log context. A failed device close only queries
// GetLastError (the value is discarded, as in the original). Frees the
// storage when DESTRUCTOR_FLAG_DELETE is set.
//

void diag_listener_delete(void *storage, uint32_t flags)
{
    DiagnosticPrefix *self = static_cast<DiagnosticPrefix *>(storage);

    if (!driver_api.close(self->device)) {
        driver_api.last_error();
    }

    driver_api.set_event(self->wake_event);
    driver_api.wait(self->thread, LISTENER_STOP_TIMEOUT_MS);

    driver_api.close(self->thread);
    driver_api.close(self->completion_event);
    driver_api.close(self->wake_event);
    driver_api.close(self->notification_event);

    self->log.~LogContext();

    if (flags & DESTRUCTOR_FLAG_DELETE) {
        operator delete(storage);
    }
}

} // namespace npetsec
