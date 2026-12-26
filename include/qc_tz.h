//
// qc_tz.h
//
// TrustZone (SCM) key wrapping for HDCP and OPM keys (qc_tz.cpp).
//

#ifndef NPETSEC_QC_TZ_H
#define NPETSEC_QC_TZ_H

#include "recovery_internal.h"
#include <windows.h>

namespace npetsec {

//
// Qualcomm TrustZone (SCM) device used to wrap HDCP and OPM keys before
// they are stored in the DPP (qc_tz.cpp).
//
// Original object 0x29980/0x2994c: {LogContext "QcTz", device handle}.
// Construction opens the first SCM device interface; destruction closes it.
//

struct QcTz {
    LogContext log;
    HANDLE device;
    QcTz();
    ~QcTz();
private:
    QcTz(const QcTz &);
    QcTz &operator=(const QcTz &);
};

unsigned char *tz_wrap_hdcp_key(QcTz *tz, const void *data, uint32_t length, uint32_t *wrapped_length);
unsigned char *tz_wrap_opm_key(QcTz *tz, const void *data, uint32_t length, uint32_t *wrapped_length);

}

#endif
