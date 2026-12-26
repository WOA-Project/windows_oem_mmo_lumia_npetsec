//
// NVI (modem NV image) update content: the default or per-variant
// modem_configuration_{update,full}.nvi file, returned as a new[] buffer
// with a terminating NUL.
//
// Original object 0x79f4/0x7c20: {LogContext "Nvi", borrowed channel}.
//

#include "lifecycle_internal.h"
#include <stdio.h>
#include <string.h>

namespace npetsec {

#define NVI_DEFAULT_UPDATE "C:\\Programs\\CommonFiles\\OEM\\Public\\NVI\\modem_configuration_update.nvi"
#define NVI_DEFAULT_FULL "C:\\Programs\\CommonFiles\\OEM\\Public\\NVI\\modem_configuration_full.nvi"
#define NVI_VARIANT_FORMAT "C:\\Programs\\CommonFiles\\OEM\\Public\\MMO\\Multivariant\\%hs\\NVI\\%s"
#define NVI_UPDATE_NAME "modem_configuration_update.nvi"
#define NVI_FULL_NAME "modem_configuration_full.nvi"

#define NVI_MAX_PATH 0x104

struct Nvi {
    LogContext log;
    Channel *channel;
    explicit Nvi(Channel *transport) : log("Nvi"), channel(transport) {}
};

struct NviConfigContext {
    LogContext log;
    Channel *channel;
    explicit NviConfigContext(Channel *transport) : log("Config"), channel(transport) {}
};

static Error file_error(const char *format, DWORD value)
{
    char message[100];
    sprintf_s(message, format, value);
    return Error(20002, message);
}

//
// Original 0x216ac: read a whole file.  The ReadFile result itself is not
// checked; a short read count is.
//
static unsigned char *nvi_read_file(Nvi *, const char *path, DWORD *size)
{
    //
    // "Preparing to read file %s."
    //

    HANDLE file = driver_api.create_file(path, GENERIC_READ, 0, 0, OPEN_EXISTING,
                                         FILE_ATTRIBUTE_NORMAL, 0);

    if (file == INVALID_HANDLE_VALUE) {
        throw file_error("Unable to open file: %d", driver_api.last_error());
    }

    *size = driver_api.file_size(file, 0);
    unsigned char *content = new unsigned char[*size + 1];
    DWORD read = 0xcccccccc;
    driver_api.read_file(file, content, *size, &read, 0);
    driver_api.close(file);

    if (read != *size) {
        throw file_error("Unable to read file: %d", driver_api.last_error());
    }

    content[*size] = 0;
    return content;
}

//
// Original 0x21938: the default image.
//
static unsigned char *nvi_read_default_image(Nvi *nvi, DWORD *size, int32_t full)
{
    return nvi_read_file(nvi, full == 0 ? NVI_DEFAULT_UPDATE : NVI_DEFAULT_FULL, size);
}

//
// Original 0x217dc: a multivariant image.  The length guard counts the raw
// format string and the update file name whichever image is requested.
//
static unsigned char *nvi_read_variant_image(Nvi *nvi, const char *variant, DWORD *size, int32_t full)
{
    NviConfigContext context(nvi->channel);
    const size_t length = strlen(variant) + strlen(NVI_VARIANT_FORMAT) +
                          strlen(NVI_UPDATE_NAME) + 1;

    if (length > NVI_MAX_PATH - 1) {
        throw Error(30002, "Variant name too long.");
    }

    char path[NVI_MAX_PATH];
    sprintf_s(path, NVI_VARIANT_FORMAT, variant, full == 0 ? NVI_UPDATE_NAME : NVI_FULL_NAME);
    return nvi_read_file(nvi, path, size);
}

}

using namespace npetsec;

//
// Original 0x15c38.  As in the original, *buffer and *bufferSize must be
// non-zero on entry (both are dereferenced, then overwritten).
//
extern "C" NPETSEC_STATUS NPETSEC_GetNviUpdateContent(const char *variant, int32_t full,
                                                      unsigned char **buffer,
                                                      uint32_t *buffer_size)
{
    return boundary([&]() {
        enter_export("NPETSEC_GetNviUpdateContent");

        if (*buffer == 0) {
            throw Error(30002, "*buffer is null.");
        }

        if (*buffer_size == 0) {
            throw Error(30002, "*bufferSize is null.");
        }

        //
        // The size is stored as soon as the file is opened, even if the
        // read then fails.
        //

        static_assert(sizeof(DWORD) == sizeof(uint32_t), "DWORD buffer size");
        DWORD *size = reinterpret_cast<DWORD *>(buffer_size);
        Nvi nvi(g_channel);

        if (!variant) {
            *buffer = nvi_read_default_image(&nvi, size, full);
        } else {
            *buffer = nvi_read_variant_image(&nvi, variant, size, full);
        }
    });
}
