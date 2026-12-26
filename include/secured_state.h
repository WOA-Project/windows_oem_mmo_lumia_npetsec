//
// secured_state.h
//
// Secured state (SSM) member of the CAM configuration (secured_state.cpp).
//

#ifndef NPETSEC_SECURED_STATE_H
#define NPETSEC_SECURED_STATE_H

#include "lifecycle_internal.h"

namespace npetsec {

//
// Security attributes for the global SSM counter mutex (SDDL: everyone and
// anonymous full access, low integrity).
//

struct SynchronizationAttributes {
    SECURITY_ATTRIBUTES security;
    PSECURITY_DESCRIPTOR descriptor;

    SynchronizationAttributes();
    virtual ~SynchronizationAttributes() noexcept(false);
};

//
// Original object "QcMode": the instance's SSM mode and the last seen
// sequence of the shared record.
//

struct SecureState : SynchronizationAttributes {
    LogContext log;
    Channel *channel;
    uint32_t sequence;
    uint32_t mode;

    explicit SecureState(Channel *);
    ~SecureState() noexcept(false) override;

    uint32_t read_mode();
    uint32_t current();
    void change(uint32_t);
    void refresh();
    void read_record(uint32_t (&)[8]);
    void write_record(const uint32_t (&)[8]);
    void apply(const uint32_t (&)[8]);
};

static_assert(sizeof(SecureState) == sizeof(void *) + sizeof(SECURITY_ATTRIBUTES) +
                                     sizeof(void *) + sizeof(LogContext) + sizeof(Channel *) + 8,
              "native SSM object fields");

SecureState *secured_config_state(Config *);                        // 0x260a0

}

#endif
