//
// sec_constants.h
//
// Readability names shared by the cleaned translation units: secure-service
// driver command numbers passed to Channel::execute, and the configuration
// access modes (CAM).
//
// The driver channel (driver_channel.cpp, channel_execute) translates each
// command number into a METHOD_BUFFERED DeviceIoControl code through the
// table in driver_commands.inc, which was extracted from the original Thumb
// switch. This header only names the numbers; it does not change the mapping.
//
// The names describe how the recovered code uses each command. They are
// reconstruction labels, not identifiers recovered from the original SDK.
//

#ifndef NPETSEC_SEC_CONSTANTS_H
#define NPETSEC_SEC_CONSTANTS_H

#include <stdint.h>

namespace npetsec {

enum SecCommand : uint32_t {
    SecCmdTerminalResponseSize = 0x00, // terminal-response length for a selection/mask
    SecCmdTerminalResponse     = 0x01, // terminal response for a 136-byte challenge
    SecCmdGetRandom            = 0x0b, // hardware random bytes
    SecCmdSetDriverLogging     = 0x15, // enable/disable driver-side logging
    SecCmdRpmbSecWrite         = 0x42, // secure RPMB write (also "create partition")
    SecCmdRpmbSecRead          = 0x43, // secure RPMB read
    SecCmdGetSecurityLevel     = 0x46, // one byte; non-zero = device not in secure mode
};

//
// Configuration access modes. Every mode except Restricted is a single bit
// so that an authorization policy row can allow several modes at once;
// Restricted (0) is only satisfied by rows that allow every mode.
//

enum CamMode : int32_t {
    CamRestricted  = 0,
    CamSwUpdate    = 1,
    CamDiagnostics = 2,
    CamService     = 4,
    CamOpen        = 8,
    CamFieldMedic  = 16,
};

} // namespace npetsec

#endif // NPETSEC_SEC_CONSTANTS_H
