//
// utilities.cpp
//
// Small exports: last-error accessors, library version, buffer release,
// version-string parsing and logging switches.
//

#include "recovery_internal.h"
#include "sec_constants.h"

#include <stdlib.h>
#include <string.h>
#include <mbstring.h>

using namespace npetsec;

//
// Values stored in the log verbosity global (g_log_level). The library's
// logger compares against these; -17 enables verbose output.
//

#define LOG_LEVEL_VERBOSE  (-17)
#define LOG_LEVEL_DEFAULT  2

//
// NPETSEC_LastError / NPETSEC_LastErrorStr
//
// Return the status code (g_last_error_code) and message (g_last_error_message) recorded
// by the most recent export. These do not touch the last error themselves.
//

extern "C" int32_t NPETSEC_LastError(void)
{
    return g_last_error_code;
}

extern "C" const char *NPETSEC_LastErrorStr(void)
{
    return g_last_error_message;
}

//
// NPETSEC_ReadVersion
//
// Returns the version of the original package this library was built from.
//

extern "C" const char *NPETSEC_ReadVersion(void)
{
    return "21.1078.417.212";
}

//
// NPETSEC_FreeBuffer
//
// Releases a buffer the library allocated with new[] on behalf of the caller
// and clears the caller's pointer.
//

extern "C" NPETSEC_STATUS NPETSEC_FreeBuffer(void **buffer)
{
    return boundary([&]() {
        enter_export("NPETSEC_FreeBuffer");

        if (*buffer) {
            delete[] static_cast<unsigned char *>(*buffer);
        }

        *buffer = 0;
    });
}

//
// NPETSEC_ParseVersionString
//
// Parses "major.minor.build.revision" with atol per field. Each field may
// carry trailing junk; only the dots are required. On failure the output
// structure (when present) is zeroed.
//
// This export does not use boundary(): unlike the shared wrapper it must
// clear *version in the Error handler, so the try/catch is spelled out.
//

extern "C" NPETSEC_STATUS NPETSEC_ParseVersionString(const char *text, NPETSEC_VERSION *version)
{
    set_last_error(0, 0);

    try {
        enter_export("NPETSEC_ParseVersionString");

        if (!text) {
            throw Error(30002, "str is null.");
        }

        if (!version) {
            throw Error(30002, "version is null");
        }

        int32_t *fields[] = {&version->major, &version->minor, &version->build, &version->revision};

        for (unsigned i = 0; i != 4; ++i) {
            *fields[i] = static_cast<int32_t>(atol(text));

            //
            // Advance past the next '.', except after the last field.
            //

            if (i != 3) {
                text = reinterpret_cast<const char *>(_mbsstr(reinterpret_cast<const unsigned char *>(text),
                                                              reinterpret_cast<const unsigned char *>(".")));

                if (!text) {
                    throw Error(30002, "Invalid format of version string");
                }

                ++text;
            }
        }

        return 0;

    } catch (const Error &e) {
        if (version) {
            memset(version, 0, sizeof(*version));
        }

        set_last_error(e.code, e.message.c_str());
        return e.code;

    } catch (...) {
        set_last_error(10000, "Generic error");
        return 10000;
    }
}

//
// NPETSEC_ValidateSimlockData
//
// Retired in the original: always reports 20011 "Not supported" without an
// Init() or authorization check.
//

extern "C" NPETSEC_STATUS NPETSEC_ValidateSimlockData(void)
{
    set_last_error(20011, "Not supported");
    return 20011;
}

//
// NPETSEC_SetVerboseLogging
//
// Switches the library log level between verbose and the default.
//

extern "C" NPETSEC_STATUS NPETSEC_SetVerboseLogging(int32_t enabled)
{
    return boundary([&]() {
        enter_export("NPETSEC_SetVerboseLogging");

        g_log_level = enabled ? LOG_LEVEL_VERBOSE : LOG_LEVEL_DEFAULT;
    });
}

//
// NPETSEC_SetDriverLogging
//
// Forwards the 32-bit enable flag to the secure driver; no response.
//

extern "C" NPETSEC_STATUS NPETSEC_SetDriverLogging(int32_t enabled)
{
    return boundary([&]() {
        LogContext context("DrvLogging");
        enter_export("NPETSEC_SetDriverLogging");

        g_channel->vtable->execute(g_channel, SecCmdSetDriverLogging, &enabled, 4, 0, 0);
    });
}
