//
// QcDiagFs: EFS2 remote file system over DIAG subsystem 0x13
// (DIAG_SUBSYS_CMD_F 0x4B, DIAG_SUBSYS_FS 0x13).
//
// Every request starts with {0x4B, 0x13, USHORT subsystem command}; every
// successful reply echoes 0x4B in its first byte and carries a zero EFS
// errno.  Heap requests are allocated with new[] and, as in the original,
// only released on the success path of each helper.  Replies land in a
// 0x1820-byte buffer pre-filled with the checked-image 0xCC pattern.
//

#include "qc_diag.h"
#include <stdio.h>
#include <string.h>

namespace npetsec {

#define DIAG_SUBSYS_CMD_F 0x4b
#define DIAG_SUBSYS_FS 0x13

enum Efs2Command : uint16_t {
    Efs2Hello = 0x00,
    Efs2Open = 0x02,
    Efs2Close = 0x03,
    Efs2Read = 0x04,
    Efs2Write = 0x05,
    Efs2Unlink = 0x08,
    Efs2Mkdir = 0x09,
    Efs2Stat = 0x0f,
    Efs2PutItem = 0x26,
    Efs2GetItem = 0x27,
    Efs2SyncNoWait = 0x30,
    Efs2SyncGetStatus = 0x31,
    Efs2MakeGoldenCopy = 0x35
};

#define EFS2_OPEN_READ 0x0
#define EFS2_OPEN_WRITE_CREATE_TRUNCATE 0x241        // O_WRONLY | O_CREAT | O_TRUNC
#define EFS2_PUT_FLAGS 0x80041                       // O_WRONLY | O_CREAT | O_AUTODIR
#define EFS2_DIRECTORY_MODE 0x1ff
#define EFS2_MAX_ITEM_SIZE 0x400
#define EFS2_TRANSFER_CHUNK 0x400
#define EFS2_MAX_PATH 0x100

#define EFS2_HELLO_ATTEMPTS 5
#define EFS2_HELLO_RETRY_DELAY 200

#define EFS2_SYNC_NOT_SUPPORTED 0x132              // ENOTSUP-style sync refusal
#define EFS2_SYNC_POLL_LIMIT 20
#define EFS2_SYNC_POLL_DELAY 200
#define EFS2_SYNC_NO_TOKEN (-1)

#define EFS2_READ_REPLY_HEADER 0x14
#define EFS2_GET_REPLY_HEADER 0x0e

static Error fs_error(int32_t code, const char *format, uint32_t value)
{
    char message[160];
    sprintf_s(message, format, value);
    return Error(code, message);
}

static void put16(unsigned char *at, uint16_t value)
{
    memcpy(at, &value, sizeof(value));
}

static void put32(unsigned char *at, uint32_t value)
{
    memcpy(at, &value, sizeof(value));
}

static uint32_t get32(const unsigned char *at)
{
    uint32_t value;
    memcpy(&value, at, sizeof(value));
    return value;
}

static void header(unsigned char *packet, Efs2Command command)
{
    packet[0] = DIAG_SUBSYS_CMD_F;
    packet[1] = DIAG_SUBSYS_FS;
    put16(packet + 2, command);
}

//
// Reply buffer with the checked-image stack pattern.
//
struct Reply {
    unsigned char bytes[QC_DIAG_MAX_RX_MESSAGE_SIZE];
    Reply() { memset(bytes, 0xcc, sizeof(bytes)); }
};

QcDiagFs::QcDiagFs() : log("QcDiagFs"), window(0)
{
}

//
// Original 0x4093c: EFS2 hello / parameter negotiation, five attempts
// 200 ms apart.  The negotiated window is the smaller of the reply's
// target byte window (+8) and host byte window (+0x10).
//
void efs_hello(QcDiagFs *fs)
{
    unsigned char request[0x2c];
    Reply reply;

    header(request, Efs2Hello);
    put32(request + 0x04, 1);           // target packet window
    put32(request + 0x08, 0x400);       // target byte window
    put32(request + 0x0c, 1);           // host packet window
    put32(request + 0x10, 0x400);       // host byte window
    put32(request + 0x14, 1);           // iteration packet window
    put32(request + 0x18, 0x400);       // iteration byte window
    put32(request + 0x1c, 1);           // version
    put32(request + 0x20, 1);           // minimum version
    put32(request + 0x24, 1);           // maximum version
    put32(request + 0x28, 0);           // feature bits

    for (uint32_t attempts = EFS2_HELLO_ATTEMPTS; attempts != 0;) {
        diag_command_run(&fs->command, request, sizeof(request), reply.bytes);

        if (reply.bytes[0] == DIAG_SUBSYS_CMD_F) {
            fs->window = get32(reply.bytes + 0x10);

            if (get32(reply.bytes + 0x08) < fs->window) {
                fs->window = get32(reply.bytes + 0x08);
            }

            //
            // "Said hello to FS subsystem, window size: %d"
            //

            return;
        }

        if (--attempts == 0) {
            throw fs_error(50004, "Parameter negotiation failed: %d", reply.bytes[0]);
        }

        driver_api.sleep(EFS2_HELLO_RETRY_DELAY);
    }
}

//
// Common failure for helpers whose EFS errno lives at errno_offset.
//
static bool succeeded(const Reply &reply, size_t errno_offset)
{
    return reply.bytes[0] == DIAG_SUBSYS_CMD_F && get32(reply.bytes + errno_offset) == 0;
}

//
// Original 0x3e72c: create one directory.
//
void efs_mkdir(QcDiagFs *fs, const char *path, uint16_t mode)
{
    const size_t length = strlen(path);
    const uint32_t size = static_cast<uint32_t>(length) + 7;
    unsigned char *request = new unsigned char[size];
    Reply reply;

    header(request, Efs2Mkdir);
    put16(request + 4, mode);
    strcpy_s(reinterpret_cast<char *>(request + 6), length + 1, path);

    //
    // "Creating dir %hs"
    //

    diag_command_run(&fs->command, request, size, reply.bytes);

    if (!succeeded(reply, 4)) {
        throw Error(50004, "Unable to create directory.");
    }

    delete[] request;
}

//
// Original 0x3e5bc: create every parent directory of an absolute path.
// Failures of individual mkdir requests (typically EEXIST) are swallowed.
//
void efs_make_parents(QcDiagFs *fs, const char *path, uint16_t mode)
{
    const size_t length = strlen(path);

    if (length == 0 || path[0] != '/') {
        throw Error(30002, "Absolute path required, but not found");
    }

    if (length > EFS2_MAX_PATH) {
        throw Error(30002, "Path is too long");
    }

    char parent[EFS2_MAX_PATH];

    for (size_t index = 1; index < length; ++index) {
        if (path[index] != '/') {
            continue;
        }

        memcpy_s(parent, sizeof(parent), path, index);
        parent[index] = 0;

        try {
            efs_mkdir(fs, parent, mode);
        } catch (...) {
        }
    }
}

//
// Original 0x3f73c: open a file, creating its parent directories first.
//
int32_t efs_open(QcDiagFs *fs, const char *path, uint32_t write, uint32_t mode)
{
    efs_make_parents(fs, path, EFS2_DIRECTORY_MODE);

    const size_t length = strlen(path);
    const uint32_t size = static_cast<uint32_t>(length) + 0xd;
    unsigned char *request = new unsigned char[size];
    Reply reply;

    header(request, Efs2Open);
    put32(request + 8, mode);
    strcpy_s(reinterpret_cast<char *>(request + 0xc), length + 1, path);
    put32(request + 4, write ? EFS2_OPEN_WRITE_CREATE_TRUNCATE : EFS2_OPEN_READ);

    diag_command_run(&fs->command, request, size, reply.bytes);

    if (!succeeded(reply, 8)) {
        throw Error(50004, "Unable to open file.");
    }

    const int32_t fd = static_cast<int32_t>(get32(reply.bytes + 4));
    delete[] request;
    return fd;
}

//
// Original 0x3f608.
//
void efs_close(QcDiagFs *fs, int32_t fd)
{
    unsigned char request[8];
    Reply reply;

    header(request, Efs2Close);
    put32(request + 4, static_cast<uint32_t>(fd));
    diag_command_run(&fs->command, request, sizeof(request), reply.bytes);

    if (!succeeded(reply, 4)) {
        throw Error(50004, "Unable to close file.");
    }
}

//
// Original 0x3f428: read up to count bytes at offset; returns the number
// of data bytes the reply carried.
//
uint32_t efs_read(QcDiagFs *fs, int32_t fd, uint32_t offset, uint32_t count, void *data)
{
    unsigned char request[0x10];
    Reply reply;

    header(request, Efs2Read);
    put32(request + 0x4, static_cast<uint32_t>(fd));
    put32(request + 0xc, offset);
    put32(request + 0x8, count);

    const DWORD returned = diag_command_run(&fs->command, request, sizeof(request), reply.bytes);

    if (!succeeded(reply, 0x10)) {
        throw Error(50004, "Unable to read file.");
    }

    const int32_t length = static_cast<int32_t>(returned) - EFS2_READ_REPLY_HEADER;

    if (length < 0) {
        //
        // "Read request returned length error."
        //

        throw Error(50004, "Unable to read file.");
    }

    memcpy_s(data, count, reply.bytes + EFS2_READ_REPLY_HEADER, static_cast<uint32_t>(length));
    return static_cast<uint32_t>(length);
}

//
// Original 0x3f1d8: write count bytes at offset; the reply must confirm
// the full count.
//
uint32_t efs_write(QcDiagFs *fs, int32_t fd, uint32_t offset, uint32_t count,
                   const void *data)
{
    const uint32_t size = count + 0xc;
    unsigned char *request = new unsigned char[size];
    Reply reply;

    header(request, Efs2Write);
    put32(request + 4, static_cast<uint32_t>(fd));
    put32(request + 8, offset);
    memcpy_s(request + 0xc, count, data, count);

    diag_command_run(&fs->command, request, size, reply.bytes);

    if (!succeeded(reply, 0x10)) {
        delete[] request;
        throw Error(50004, "Unable to write file.");
    }

    if (get32(reply.bytes + 0xc) != count) {
        //
        // "Write request returned length error."
        //

        delete[] request;
        throw Error(50004, "Unable to write file.");
    }

    delete[] request;
    return get32(reply.bytes + 0xc);
}

//
// Original 0x40574: unlink.  The failure message really is the mkdir one.
//
void efs_unlink(QcDiagFs *fs, const char *path)
{
    const size_t length = strlen(path);
    const uint32_t size = static_cast<uint32_t>(length) + 5;
    unsigned char *request = new unsigned char[size];
    Reply reply;

    header(request, Efs2Unlink);
    strcpy_s(reinterpret_cast<char *>(request + 4), length + 1, path);

    //
    // "Unlinking file %hs"
    //

    diag_command_run(&fs->command, request, size, reply.bytes);

    if (!succeeded(reply, 4)) {
        throw Error(50004, "Unable to create directory.");
    }

    delete[] request;
}

//
// Original 0x3fbcc: stat; returns the file size (reply +0xc).
//
void efs_stat(QcDiagFs *fs, const char *path, uint32_t *size)
{
    *size = 0;

    const size_t length = strlen(path);
    const uint32_t request_size = static_cast<uint32_t>(length) + 5;
    unsigned char *request = new unsigned char[request_size];
    Reply reply;

    header(request, Efs2Stat);
    strcpy_s(reinterpret_cast<char *>(request + 4), length + 1, path);

    diag_command_run(&fs->command, request, request_size, reply.bytes);

    if (!succeeded(reply, 4)) {
        throw Error(50004, "Unable to stat named file.");
    }

    *size = get32(reply.bytes + 0xc);
    delete[] request;
}

//
// Original 0x3fdac: EFS2 put (item file write), at most 0x400 bytes.
// Reply errno sits at the unaligned offset 6 after the sequence number.
//
void efs_put(QcDiagFs *fs, const char *path, const void *data, uint32_t size)
{
    if (size > EFS2_MAX_ITEM_SIZE) {
        throw fs_error(50004, "Too large buffer for item file write.", size);
    }

    //
    // "Writing item file %s"
    //

    const size_t length = strlen(path);
    const uint32_t request_size = size + static_cast<uint32_t>(length) + 0xf;
    unsigned char *request = new unsigned char[request_size];
    Reply reply;

    header(request, Efs2PutItem);
    put16(request + 0xc, 1);            // sequence number
    put32(request + 0x8, EFS2_PUT_FLAGS);
    put32(request + 0x4, size);
    memcpy_s(request + 0xe, size, data, size);
    strcpy_s(reinterpret_cast<char *>(request + 0xe + size), length + 1, path);

    diag_command_run(&fs->command, request, request_size, reply.bytes);

    if (!succeeded(reply, 6)) {
        throw Error(50004, "Unable to write item file.");
    }

    delete[] request;
}

//
// Original 0x40010: EFS2 get (item file read).  Returns a new[] buffer of
// the reply payload; *size receives its length.
//
unsigned char *efs_get(QcDiagFs *fs, const char *path, uint32_t *size)
{
    uint32_t file_size;
    efs_stat(fs, path, &file_size);
    *size = 0;

    const size_t length = strlen(path);
    const uint32_t request_size = static_cast<uint32_t>(length) + 0xf;
    unsigned char *request = new unsigned char[request_size];
    Reply reply;

    header(request, Efs2GetItem);
    put32(request + 0x8, static_cast<uint32_t>(length));
    put16(request + 0xc, 1);            // sequence number
    put32(request + 0x4, file_size);
    strcpy_s(reinterpret_cast<char *>(request + 0xe), length + 1, path);

    const DWORD returned = diag_command_run(&fs->command, request, request_size, reply.bytes);

    if (!succeeded(reply, 8)) {
        throw Error(50004, "Unable to read item file.");
    }

    if (returned < EFS2_GET_REPLY_HEADER) {
        throw fs_error(50004, "Invalid response message size from DCI: %d bytes.", returned);
    }

    *size = returned - EFS2_GET_REPLY_HEADER;
    unsigned char *data = new unsigned char[*size];

    //
    // "Get bytes: %d (reported %d)"
    //

    memcpy_s(data, *size, reply.bytes + EFS2_GET_REPLY_HEADER, *size);
    delete[] request;
    return data;
}

//
// Original 0x40400: Fs::ReadFile, a whole data file in 0x400-byte reads.
//
unsigned char *efs_read_file(QcDiagFs *fs, const char *path, uint32_t *size)
{
    uint32_t remaining;
    efs_stat(fs, path, &remaining);
    *size = 0;

    unsigned char *data = new unsigned char[remaining];
    const int32_t fd = efs_open(fs, path, 0, 0);

    while (remaining != 0) {
        const uint32_t chunk = remaining < EFS2_TRANSFER_CHUNK ? remaining : EFS2_TRANSFER_CHUNK;
        const uint32_t count = efs_read(fs, fd, *size, chunk, data + *size);

        //
        // "Fs::ReadFile-ed count=%i readLength=%i bytes from fileName %s"
        //

        if (count != chunk) {
            //
            // "Reading failed; some data missing: %d of %d bytes"
            //

            throw Error(50004, "Reading file failed.");
        }

        remaining -= chunk;
        *size += chunk;
    }

    efs_close(fs, fd);
    return data;
}

//
// Original 0x40300: Fs::WriteFile, a whole data file in 0x400-byte writes.
//
void efs_write_file(QcDiagFs *fs, const char *path, uint32_t mode, const void *data,
                    uint32_t size)
{
    const int32_t fd = efs_open(fs, path, 1, mode);
    uint32_t offset = 0;

    while (size != 0) {
        const uint32_t chunk = size < EFS2_TRANSFER_CHUNK ? size : EFS2_TRANSFER_CHUNK;
        const uint32_t written = efs_write(fs, fd, offset, chunk,
                                           static_cast<const unsigned char *>(data) + offset);

        if (written != chunk) {
            throw fs_error(50004, "Writing to file failed.", chunk);
        }

        //
        // "Fs::WriteFile-ed bytesWritten=%i writeLength=%i bytes to fileName %s"
        //

        size -= chunk;
        offset += chunk;
    }

    efs_close(fs, fd);
}

//
// Original 0x40754: ask the modem to make a golden copy of its file system
// below "/".  The request carries a USHORT sequence number of 1 before the
// path; the reply carries a DWORD EFS errno at offset 6.  Unlike the other
// helpers, the request is also released when the command fails.
//
void efs_make_golden_copy(QcDiagFs *fs)
{
    static const char root[] = "/";
    const size_t length = strlen(root);
    const uint32_t size = static_cast<uint32_t>(length) + 7;
    unsigned char *request = new unsigned char[size];
    Reply reply;

    header(request, Efs2MakeGoldenCopy);
    put16(request + 4, 1);
    strcpy_s(reinterpret_cast<char *>(request + 6), length + 1, root);

    //
    // "Requesting golden copy of %hs"
    //

    try {
        diag_command_run(&fs->command, request, size, reply.bytes);

        if (!succeeded(reply, 6)) {

            //
            // "Creating golden copy failed: %d" (EFS errno) or
            // "Golden copy request response error: %d" (reply command).
            //

            throw Error(50004, "Unable to create golden copy.");
        }
    } catch (...) {
        delete[] request;
        throw;
    }

    delete[] request;
}

//
// Original 0x3e380: start a modem file-system sync of path (EFS2
// SYNC_NO_WAIT).  The request is {header, two unwritten heap bytes,
// path}.  The reply carries the sync token at +6 and the errno at +10;
// errno 0x132 (sync unsupported) yields no token (-1) instead of failing.
//
int32_t efs_sync_start(QcDiagFs *fs, const char *path)
{
    const uint32_t length = static_cast<uint32_t>(strlen(path));
    const uint32_t size = length + 7;
    unsigned char *request = new unsigned char[size];
    Reply reply;
    int32_t token = EFS2_SYNC_NO_TOKEN;

    header(request, Efs2SyncNoWait);
    strcpy_s(reinterpret_cast<char *>(request + 6), length + 1, path);
    diag_command_run(&fs->command, request, size, reply.bytes);

    if (reply.bytes[0] == DIAG_SUBSYS_CMD_F && get32(reply.bytes + 10) == 0) {
        token = static_cast<int32_t>(get32(reply.bytes + 6));

    } else {
        if (reply.bytes[0] != DIAG_SUBSYS_CMD_F) {
            throw Error(50004, "Unable to sync filesystem directory.");
        }

        if (get32(reply.bytes + 10) != EFS2_SYNC_NOT_SUPPORTED) {
            throw fs_error(50004, "Unable to sync filesystem directory (%d)",
                           get32(reply.bytes + 10));
        }
    }

    delete[] request;
    return token;
}

//
// Original 0x3e134: poll a sync token (EFS2 SYNC_GET_STATUS).  Without a
// token the sync counts as complete.  The request is {header, two
// unwritten heap bytes, token, path}; the reply carries the completion
// flag at +6 and the errno at +7.
//
uint32_t efs_sync_status(QcDiagFs *fs, int32_t token, const char *path)
{
    if (token == EFS2_SYNC_NO_TOKEN) {
        return 1;
    }

    const uint32_t length = static_cast<uint32_t>(strlen(path));
    const uint32_t size = length + 11;
    unsigned char *request = new unsigned char[size];
    Reply reply;

    header(request, Efs2SyncGetStatus);
    put32(request + 6, static_cast<uint32_t>(token));
    strcpy_s(reinterpret_cast<char *>(request + 10), length + 1, path);
    diag_command_run(&fs->command, request, size, reply.bytes);

    if (reply.bytes[0] != DIAG_SUBSYS_CMD_F || get32(reply.bytes + 7) != 0) {
        throw Error(50004, "Unable to poll filesystem syncing status.");
    }

    const uint32_t complete = reply.bytes[6] != 0 ? 1 : 0;

    delete[] request;
    return complete;
}

//
// Original 0x3fb3c: sync the whole modem file system ("/") and poll its
// status up to 20 more times 200 ms apart; a timeout is only logged.
//
void efs_sync_root(QcDiagFs *fs)
{
    const int32_t token = efs_sync_start(fs, "/");

    for (uint32_t polls = 0;;) {
        if (efs_sync_status(fs, token, "/")) {
            return;
        }

        if (++polls > EFS2_SYNC_POLL_LIMIT) {
            //
            // "Timeout while flushing modem filesystem."
            //

            return;
        }

        driver_api.sleep(EFS2_SYNC_POLL_DELAY);
    }
}

}
