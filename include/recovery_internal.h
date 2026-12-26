//
// recovery_internal.h
//
// Core types shared by every translation unit: the Sec::Error exception,
// the driver channel and configuration (CAM) objects, the log context,
// the export boundary and the library globals.
//

#ifndef NPETSEC_RECOVERY_INTERNAL_H
#define NPETSEC_RECOVERY_INTERNAL_H

#include "npetsec.h"
#include <stddef.h>
#include <string>

namespace npetsec {

//
// The original throws two kinds of exceptions: Sec::Error objects (status
// code and message) and bare Sec::ErrorCodes enum values from the
// transport, which only some handlers catch.
//

enum class TransportErrorCode : int32_t {};

struct Error {
    int32_t code;
    std::string message;

    Error(int32_t value, const char *text) : code(value), message(text) {}
};

//
// Security driver channel: {destroy, open, close, execute}.  execute sends
// a library command number with request and reply buffers.
//

struct Channel;

typedef void (*Execute)(Channel *, uint32_t, const void *, uint32_t, void *, uint32_t);

struct ChannelVtable {
    void (*destroy)(Channel *, uint32_t);
    void (*initialize)(Channel *);
    void (*close)(Channel *);
    Execute execute;
};

struct Channel {
    const ChannelVtable *vtable;
};

static_assert(offsetof(ChannelVtable, execute) == 3 * sizeof(void *), "native vtable slots");
static_assert(sizeof(NPETSEC_VERSION) == 16, "four wire-width signed words");

struct Config;

//
// Library globals (original .data addresses in the comments).
//

extern Channel *g_channel;                      // 0x10085f8c
extern Config *g_config;                        // 0x10085f94
extern void *g_log_file;                        // 0x10085fa4
extern int32_t g_log_level;                     // 0x10085fac
extern int32_t g_last_error_code;               // 0x10085f90
extern char g_last_error_message[200];          // 0x10086010

void authorize_export(Config *config, const char *export_name);     // 0x13c68
const char *cam_mode_name(int32_t mode);                            // 0x13eb0
void set_last_error(int32_t code, const char *message);             // 0x1d2f0
void enter_export(const char *export_name);                         // 0x1d33c

//
// Named logging scope.  The original's log output is not reproduced; the
// object keeps its owned name copy and closes the log file on destruction.
//

struct LogContext {
    char *name;

    explicit LogContext(const char *text);
    ~LogContext();

private:
    LogContext(const LogContext &);
    LogContext &operator=(const LogContext &);
};

//
// Original 0x6d7c/0x6db8: owned context name and borrowed native channel.
//

struct ConfigContext {
    LogContext log;
    Channel *channel;

    explicit ConfigContext(Channel *transport) : log("Config"), channel(transport) {}
    ~ConfigContext() {}
};

//
// Configuration access mode (CAM) object; mode holds a CamMode value.
//

struct ConfigVtable {
    void (*destroy)(Config *, uint32_t);
    void (*change)(Config *, int32_t, int32_t);
};

struct Config {
    const ConfigVtable *vtable;
    LogContext log;
    Channel *channel;
    int32_t mode;

    Config(Channel *transport, const ConfigVtable *methods)
        : vtable(methods), log("CAM"), channel(transport), mode(0) {}
};

static_assert(offsetof(Config, mode) == 3 * sizeof(void *), "native CAM field, original +0xc");

//
// Export boundary: clears the last error, runs the body and converts any
// exception into the returned status and the recorded last error.
//

template<class Body>
NPETSEC_STATUS boundary(Body body)
{
    set_last_error(0, 0);

    try {
        body();
        return 0;

    } catch (const Error &e) {
        set_last_error(e.code, e.message.c_str());
        return e.code;

    } catch (...) {
        set_last_error(10000, "Generic error");
        return 10000;
    }
}

//
// Shared driver services.
//

void rpmb_read(Channel *channel, int32_t id, void *buffer, uint32_t *length);       // 0x2afd8
void rpmb_write(Channel *channel, int32_t id, const void *buffer, uint32_t length); // 0x2b138
void rpmb_create_partition(Channel *channel);                                       // 0x2b230
void get_random(Channel *channel, void *buffer, uint32_t length);                   // 0x29b3c
uint32_t read_security_level(Channel *);                                            // 0x104ac
uint32_t is_production_done(Channel *);                                             // 0x14a04
uint32_t is_secure_boot_enabled(Channel *);                                         // 0x22b00
uint32_t validate_npc_identifiers(Channel *);

}

#endif
