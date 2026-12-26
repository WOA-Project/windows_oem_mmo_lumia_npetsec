//
// Secured state (SSM) member of the CAM config.
//
// A cross-process record of eight DWORDs is kept by the secure side:
//
//   [0]     initialized flag
//   [1]     sequence (bumped by refresh() to resync other instances)
//   [2..7]  reference counts indexed by 2 + SSM mode
//
// Every read-modify-write runs under Global\NpetsecSsmCounterLock.  The
// modem mode is recomputed from the counters with priority 2, 3, 0, 5 and
// otherwise 1, and pushed to the modem when it differs.
//

#include "secured_state.h"
#include "qc_diag.h"
#include "sec_constants.h"
#include <stdio.h>
#include <string.h>

namespace npetsec {

#define DRIVER_COMMAND_SD_ENABLED       0xd
#define DRIVER_COMMAND_SSM_SET_MODE     0xe
#define DRIVER_COMMAND_SD_AUTHENTICATED 0x13
#define DRIVER_COMMAND_SSM_READY        0x2a
#define DRIVER_COMMAND_SSM_READ_RECORD  0x3c
#define DRIVER_COMMAND_SSM_WRITE_RECORD 0x3d

#define SSM_RECORD_PACKET_BYTES         50
#define SSM_RECORD_INITIALIZED          0
#define SSM_RECORD_SEQUENCE             1
#define SSM_RECORD_COUNTERS             2

#define SSM_READY_ATTEMPTS              120
#define SSM_READY_DELAY_MS              500
#define SSM_CHANGE_ATTEMPTS             20
#define SSM_CHANGE_DELAY_MS             100

//
// SSM modes as stored in the instance and record.  The modem's ASCII
// mode '6' is SSM mode 5, and mode 5 is sent to the modem as 6.
//
enum SsmMode : uint32_t {
    SsmMode0 = 0,
    SsmMode1 = 1,                       // default / restricted
    SsmMode2 = 2,
    SsmMode3 = 3,
    SsmMode5 = 5
};

#define SSM_MODEM_WIRE_MODE5            6

#define CONFIG_DELETE_SELF              1

SynchronizationAttributes::SynchronizationAttributes() : security{}, descriptor(0)
{
    if (!driver_api.descriptor(L"D:(A;;GA;;;WD)(A;;GA;;;AN)S:(ML;;NW;;;S-1-16-0)",
                               1,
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
}

SynchronizationAttributes::~SynchronizationAttributes() noexcept(false)
{
    if (descriptor)
        driver_api.heap_free(driver_api.process_heap(), 0, descriptor);

    descriptor = 0;
}

//
// Scoped owner of the global SSM counter mutex.  Abandoned ownership is
// accepted.
//
class ModeLock {
    HANDLE mutex;

public:
    explicit ModeLock(SecureState *state)
    {
        mutex = driver_api.create_mutex(&state->security, FALSE, "Global\\NpetsecSsmCounterLock");
        if (!mutex) {
            char text[100];
            sprintf_s(text,
                      "Unable to create synchronization mutex: %d",
                      static_cast<int32_t>(driver_api.last_error()));
            throw Error(10001, text);
        }

        DWORD wait = driver_api.wait(mutex, INFINITE);
        if (wait != WAIT_OBJECT_0 && wait != WAIT_ABANDONED) {
            char text[100];
            sprintf_s(text,
                      "Unable to wait for mutex object: %d",
                      static_cast<int32_t>(driver_api.last_error()));
            throw Error(10001, text);
        }
    }

    ~ModeLock()
    {
        driver_api.release(mutex);
        driver_api.close(mutex);
    }

private:
    ModeLock(const ModeLock &);
    ModeLock &operator=(const ModeLock &);
};

void SecureState::read_record(uint32_t (&record)[8])
{
    unsigned char reply[SSM_RECORD_PACKET_BYTES] = {};

    channel->vtable->execute(channel, DRIVER_COMMAND_SSM_READ_RECORD, 0, 0, reply, sizeof(reply));
    memcpy(record, reply, sizeof(record));
}

void SecureState::write_record(const uint32_t (&record)[8])
{
    unsigned char request[SSM_RECORD_PACKET_BYTES] = {};

    memcpy(request, record, sizeof(record));
    channel->vtable->execute(channel, DRIVER_COMMAND_SSM_WRITE_RECORD, request, sizeof(request), 0, 0);
}

//
// Waits for the modem SSM to report ready, then reads its ASCII mode
// from the modem EFS.
//
uint32_t SecureState::read_mode()
{
    for (uint32_t attempts = SSM_READY_ATTEMPTS; ; ) {
        uint32_t ready = 0;

        channel->vtable->execute(channel, DRIVER_COMMAND_SSM_READY, 0, 0, &ready, 4);

        if (ready == 1) {
            char value[256] = {};
            uint32_t length = sizeof(value);
            Qc qc(channel);

            qc_read_efs_item_file(&qc, "/nv/item_files/modem/ssm_mode", value, &length);

            switch (value[0]) {
            case '0': return SsmMode0;
            case '1': return SsmMode1;
            case '2': return SsmMode2;
            case '3': return SsmMode3;
            case '6': return SsmMode5;
            default: throw Error(20002, "Unable to read current security mode!");
            }
        }

        if (!--attempts)
            throw Error(20002, "Modem SSM ready wait timeout.");

        driver_api.sleep(SSM_READY_DELAY_MS);
    }
}

//
// Selects the mode implied by the record's counters and switches the
// modem to it if needed, polling until the modem reports the new mode.
//
void SecureState::apply(const uint32_t (&record)[8])
{
    uint32_t current_mode = read_mode();

    uint32_t desired = record[SSM_RECORD_COUNTERS + SsmMode2] ? SsmMode2 :
                       record[SSM_RECORD_COUNTERS + SsmMode3] ? SsmMode3 :
                       record[SSM_RECORD_COUNTERS + SsmMode0] ? SsmMode0 :
                       record[SSM_RECORD_COUNTERS + SsmMode5] ? SsmMode5 :
                                                                SsmMode1;
    if (current_mode == desired)
        return;

    uint32_t command_mode = desired == SsmMode5 ? SSM_MODEM_WIRE_MODE5 : desired;
    channel->vtable->execute(channel, DRIVER_COMMAND_SSM_SET_MODE, &command_mode, 4, 0, 0);

    for (unsigned attempt = 0; attempt != SSM_CHANGE_ATTEMPTS; ++attempt) {
        if (read_mode() == desired)
            return;

        driver_api.sleep(SSM_CHANGE_DELAY_MS);
    }

    throw Error(20001, "Unable to change mode; the modem mode did not change.");
}

//
// Initial mode 2 is kept only when SuperDongle is disabled or already
// authenticated; otherwise the instance starts restricted (mode 1).  The
// first instance after boot seeds the counter of the modem's current
// mode.
//
SecureState::SecureState(Channel *transport)
    : log("QcMode"), channel(transport), sequence(0), mode(SsmMode1)
{
    ModeLock lock(this);
    uint32_t record[8] = {};

    read_record(record);

    uint32_t initial = read_mode();
    uint8_t enabled = 0, authenticated = 0;

    channel->vtable->execute(channel, DRIVER_COMMAND_SD_ENABLED, 0, 0, &enabled, 1);
    channel->vtable->execute(channel, DRIVER_COMMAND_SD_AUTHENTICATED, 0, 0, &authenticated, 1);

    if (initial == SsmMode2 && (!enabled || authenticated)) {
        if (!record[SSM_RECORD_INITIALIZED])
            record[SSM_RECORD_COUNTERS + SsmMode2] = 1;

        ++record[SSM_RECORD_COUNTERS + SsmMode2];
        mode = SsmMode2;

    } else {
        if (!record[SSM_RECORD_INITIALIZED] && initial == SsmMode3)
            record[SSM_RECORD_COUNTERS + SsmMode3] = 1;

        ++record[SSM_RECORD_COUNTERS + SsmMode1];
        mode = SsmMode1;
    }

    sequence = record[SSM_RECORD_SEQUENCE];
    apply(record);

    record[SSM_RECORD_INITIALIZED] = 1;
    write_record(record);
}

SecureState::~SecureState() noexcept(false)
{
    ModeLock lock(this);
    uint32_t record[8] = {};

    read_record(record);
    --record[SSM_RECORD_COUNTERS + mode];
    apply(record);
    write_record(record);
}

uint32_t SecureState::current()
{
    ModeLock lock(this);

    return mode;
}

void SecureState::change(uint32_t requested)
{
    if (requested == mode)
        return;

    ModeLock lock(this);
    uint32_t record[8] = {};

    read_record(record);

    if (record[SSM_RECORD_COUNTERS + mode])
        --record[SSM_RECORD_COUNTERS + mode];

    ++record[SSM_RECORD_COUNTERS + requested];
    apply(record);

    mode = requested;
    write_record(record);
}

//
// Bumps the shared sequence if no other instance has done so since this
// one last looked, re-applying the counters.
//
void SecureState::refresh()
{
    ModeLock lock(this);
    uint32_t record[8] = {};

    read_record(record);

    if (sequence == record[SSM_RECORD_SEQUENCE]) {
        ++record[SSM_RECORD_SEQUENCE];
        apply(record);
        write_record(record);
    }

    sequence = record[SSM_RECORD_SEQUENCE];
}

//
// Config with the secured state appended, created by original 0x260c8
// (the state lives at base + 16 on ARM32).
//
struct SecuredConfig {
    Config base;
    SecureState state;
    explicit SecuredConfig(Channel *);
};

static_assert(sizeof(SecuredConfig) == sizeof(Config) + sizeof(SecureState),
              "native base and secured-state composition");

static void destroy(Config *base, uint32_t flags)
{
    SecuredConfig *self = reinterpret_cast<SecuredConfig *>(base);

    self->~SecuredConfig();

    if (flags & CONFIG_DELETE_SELF)
        operator delete(self);
}

//
// CAM change hook: CAM Restricted/SwUpdate/Open/FieldMedic map to SSM modes
// 1/0/2/5, any other CAM mode to SSM mode 3.
//
static void change(Config *base, int32_t mode, int32_t external)
{
    config_change_mode(base, mode, external);

    SecuredConfig *self = reinterpret_cast<SecuredConfig *>(base);
    uint32_t mapped = mode == CamRestricted ? SsmMode1 :
                      mode == CamSwUpdate   ? SsmMode0 :
                      mode == CamOpen       ? SsmMode2 :
                      mode == CamFieldMedic ? SsmMode5 :
                                              SsmMode3;

    self->state.change(mapped);
}

static const ConfigVtable methods = {destroy, change};

SecuredConfig::SecuredConfig(Channel *channel) : base(channel, &methods), state(channel)
{
    if (state.current() == SsmMode2)
        base.mode = CamOpen;
}

Config *create_secured_config(Channel *channel)
{
    return &(new SecuredConfig(channel))->base;
}

//
// Original 0x26084: SSM resync callback.
//
void secured_config_refresh(Config *base)
{
    reinterpret_cast<SecuredConfig *>(base)->state.refresh();
}

//
// Original 0x260a0.
//
SecureState *secured_config_state(Config *base)
{
    //
    // The original accessor is base + 16, not RTTI or a dynamic/base-object
    // fallback.
    //
    return &reinterpret_cast<SecuredConfig *>(base)->state;
}

}
