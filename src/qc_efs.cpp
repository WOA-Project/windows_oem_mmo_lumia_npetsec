//
// Qc EFS wrappers and the NPETSEC_QcEfs* exports.
//
// Each wrapper builds a QcDiagFs (which negotiates with the modem file
// system) for the duration of one operation.
//

#include "qc_diag.h"
#include <stdio.h>
#include <string.h>

namespace npetsec {

//
// Files shorter than this go through the EFS2 item (put) interface,
// longer ones through open/write/close.
//

#define QC_EFS_ITEM_WRITE_LIMIT 0x6b

static Error too_small(uint32_t have, uint32_t needed)
{
    char message[100];
    sprintf_s(message, "Too small buffer for EFS file (have %d needed %d)", have, needed);
    return Error(20010, message);
}

//
// Original 0x255d0: DeleteEfsFile.
//
void qc_delete_efs_file(Qc *, const char *path)
{
    QcDiagFs fs;
    efs_hello(&fs);
    efs_unlink(&fs, path);
}

//
// Original 0x25184: GetEfsFileSize.
//
uint32_t qc_get_efs_file_size(Qc *, const char *path)
{
    QcDiagFs fs;
    efs_hello(&fs);

    uint32_t size;
    efs_stat(&fs, path, &size);
    return size;
}

//
// Original 0x259d4: WriteEfsItemFile.
//
void qc_write_efs_item_file(Qc *, const char *path, const void *data, uint32_t size)
{
    QcDiagFs fs;
    efs_hello(&fs);

    //
    // "WriteEfsItemFile-ing %i bytes from fileName %s."
    //

    efs_put(&fs, path, data, size);
}

//
// Original 0x258bc: ReadEfsItemFile.
//
void qc_read_efs_item_file(Qc *, const char *path, void *data, uint32_t *size)
{
    QcDiagFs fs;
    efs_hello(&fs);

    //
    // "ReadEfsItemFile-ing %i bytes from fileName %s."
    //

    uint32_t length;
    unsigned char *content = efs_get(&fs, path, &length);

    if (*size < length) {
        delete[] content;
        throw too_small(*size, length);
    }

    memcpy_s(data, *size, content, length);
    *size = length;
    delete[] content;
}

//
// Original 0x25638: ReadEfsFile is an item-file read.
//
void qc_read_efs_file(Qc *qc, const char *path, void *data, uint32_t *size)
{
    qc_read_efs_item_file(qc, path, data, size);
}

//
// Original 0x256d4: WriteEfsFile picks the item or data-file path by size.
//
void qc_write_efs_file(Qc *qc, const char *path, const void *data, uint32_t size)
{
    if (size < QC_EFS_ITEM_WRITE_LIMIT) {
        qc_write_efs_item_file(qc, path, data, size);
    } else {
        qc_write_efs_data_file(qc, path, data, size);
    }
}

//
// Original 0x25708: ReadEfsDataFile.
//
void qc_read_efs_data_file(Qc *, const char *path, void *data, uint32_t *size)
{
    QcDiagFs fs;
    efs_hello(&fs);

    uint32_t length;
    unsigned char *content = efs_read_file(&fs, path, &length);

    if (*size < length) {
        delete[] content;
        throw too_small(*size, length);
    }

    memcpy_s(data, *size, content, length);
    delete[] content;
    *size = length;
}

//
// Original 0x25820: WriteEfsDataFile.
//
void qc_write_efs_data_file(Qc *, const char *path, const void *data, uint32_t size)
{
    QcDiagFs fs;
    efs_hello(&fs);
    efs_write_file(&fs, path, 0x1ff, data, size);
}

}

using namespace npetsec;

//
// Original 0x19d44.
//
extern "C" NPETSEC_STATUS NPETSEC_QcEfsFileDelete(const char *file_name)
{
    return boundary([&]() {
        enter_export("NPETSEC_QcEfsFileDelete");

        if (!file_name) {
            throw Error(30002, "fileName is null.");
        }

        Qc qc(g_channel);
        qc_delete_efs_file(&qc, file_name);
    });
}

//
// Original 0x19e44.
//
extern "C" NPETSEC_STATUS NPETSEC_QcEfsGetFileSize(const char *file_name, uint32_t *size)
{
    return boundary([&]() {
        enter_export("NPETSEC_QcEfsGetFileSize");

        if (!file_name) {
            throw Error(30002, "fileName is null.");
        }

        if (!size) {
            throw Error(30002, "size is null.");
        }

        Qc qc(g_channel);
        *size = qc_get_efs_file_size(&qc, file_name);
    });
}

//
// Original 0x1a348.
//
extern "C" NPETSEC_STATUS NPETSEC_QcEfsItemFileWrite(const char *file_name, const void *data,
                                                     uint32_t data_length)
{
    return boundary([&]() {
        enter_export("NPETSEC_QcEfsItemFileWrite");

        if (!file_name) {
            throw Error(30002, "fileName is null.");
        }

        if (!data) {
            throw Error(30002, "data is null.");
        }

        Qc qc(g_channel);
        qc_write_efs_item_file(&qc, file_name, data, data_length);
    });
}

//
// Original 0x1a1f4.
//
extern "C" NPETSEC_STATUS NPETSEC_QcEfsItemFileRead(const char *file_name, void *data,
                                                    uint32_t *data_length)
{
    return boundary([&]() {
        enter_export("NPETSEC_QcEfsItemFileRead");

        if (!file_name) {
            throw Error(30002, "fileName is null.");
        }

        if (!data) {
            throw Error(30002, "data is null.");
        }

        if (!data_length) {
            throw Error(30002, "dataLength is null.");
        }

        Qc qc(g_channel);
        qc_read_efs_item_file(&qc, file_name, data, data_length);
    });
}

//
// Original 0x1a470.
//
extern "C" NPETSEC_STATUS NPETSEC_QcEfsFileRead(const char *file_name, void *data,
                                                uint32_t *data_length)
{
    return boundary([&]() {
        enter_export("NPETSEC_QcEfsFileRead");

        if (!file_name) {
            throw Error(30002, "fileName is null.");
        }

        if (!data) {
            throw Error(30002, "data is null.");
        }

        if (!data_length) {
            throw Error(30002, "dataLength is null.");
        }

        Qc qc(g_channel);
        qc_read_efs_file(&qc, file_name, data, data_length);
    });
}

//
// Original 0x1a5c4.
//
extern "C" NPETSEC_STATUS NPETSEC_QcEfsFileWrite(const char *file_name, const void *data,
                                                 uint32_t data_length)
{
    return boundary([&]() {
        enter_export("NPETSEC_QcEfsFileWrite");

        if (!file_name) {
            throw Error(30002, "fileName is null.");
        }

        if (!data) {
            throw Error(30002, "data is null.");
        }

        Qc qc(g_channel);
        qc_write_efs_file(&qc, file_name, data, data_length);
    });
}

//
// Original 0x19f78.
//
extern "C" NPETSEC_STATUS NPETSEC_QcEfsDataFileRead(const char *file_name, void *data,
                                                    uint32_t *data_length)
{
    return boundary([&]() {
        enter_export("NPETSEC_QcEfsDataFileRead");

        if (!file_name) {
            throw Error(30002, "fileName is null.");
        }

        if (!data) {
            throw Error(30002, "data is null.");
        }

        if (!data_length) {
            throw Error(30002, "dataLength is null.");
        }

        Qc qc(g_channel);
        qc_read_efs_data_file(&qc, file_name, data, data_length);
    });
}

//
// Original 0x1a0cc.
//
extern "C" NPETSEC_STATUS NPETSEC_QcEfsDataFileWrite(const char *file_name, const void *data,
                                                     uint32_t data_length)
{
    return boundary([&]() {
        enter_export("NPETSEC_QcEfsDataFileWrite");

        if (!file_name) {
            throw Error(30002, "fileName is null.");
        }

        if (!data) {
            throw Error(30002, "data is null.");
        }

        Qc qc(g_channel);
        qc_write_efs_data_file(&qc, file_name, data, data_length);
    });
}
