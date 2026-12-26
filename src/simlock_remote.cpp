//
// SIM lock exports.
//
// Every SIM lock operation is one fixed-size packet exchange with the
// security driver (command 0x0c, IOCTL 0x9c412430).  The request is 0x1204
// bytes with the operation code in byte 0; the reply is 0x1158 bytes with
// the firmware ReturnCode DWORD at offset 0 (high bit set on failure).
// No native pointers or structure layouts are serialized.
//
// Temporary-unlock expiration notifications use command 0x48 instead.
//
// Original object 0x374c/0x38bc: {LogContext "Simlock", borrowed channel}.
//

#include "ased_internal.h"
#include "dpp_internal.h"
#include "recovery_internal.h"
#include <stdio.h>
#include <string.h>
#include <windows.h>

namespace npetsec {

#define DRIVER_COMMAND_SIMLOCK                  0x0c
#define DRIVER_COMMAND_SIMLOCK_NOTIFICATION     0x48

#define SIMLOCK_REQUEST_SIZE                    0x1204
#define SIMLOCK_RESPONSE_SIZE                   0x1158

//
// Operation codes (request byte 0).
//

enum SimlockOperation : uint8_t {
    SimlockOpValidateData = 0x01,
    SimlockOpGetRemoteRequest = 0x02,
    SimlockOpProcessRemoteResponse = 0x03,
    SimlockOpUnlock = 0x06,
    SimlockOpValidateSim = 0x07,
    SimlockOpQueryStatus = 0x0b,
    SimlockOpGetUnlockEndTime = 0x0d,
    SimlockOpResetToLocked = 0x0e,
    SimlockOpApplyRemoteChanges = 0xa0
};

//
// Request layout.
//

#define SIMLOCK_REQ_SUBOPERATION                0x01
#define SIMLOCK_REQ_UNLOCK_CODE                 0x02
#define SIMLOCK_REQ_UNLOCK_CODE_SIZE            20
#define SIMLOCK_REQ_LEVEL                       0x16
#define SIMLOCK_REQ_IDENTITY0                   0x17
#define SIMLOCK_REQ_IDENTITY1                   0x31
#define SIMLOCK_REQ_REMOTE_SELECTOR             0x4b
#define SIMLOCK_REQ_REMOTE_LENGTH               0x4c
#define SIMLOCK_REQ_REMOTE_DATA                 0x4e
#define SIMLOCK_REQ_REMOTE_DATA_SIZE            0x1000
#define SIMLOCK_REQ_CHANGES                     0x1050
#define SIMLOCK_REQ_SIGNATURE_HEADER            0x1058      // 2 bytes
#define SIMLOCK_REQ_SIGNATURE_INFO              0x105a      // 4 bytes
#define SIMLOCK_REQ_KEYS                        0x105e
#define SIMLOCK_REQ_SIGNATURE                   0x10fe
#define SIMLOCK_REQ_SIGNATURE_SIZE              0x100
#define SIMLOCK_REQ_LOCK_LENGTH                 0x11fe
#define SIMLOCK_REQ_LOCK_DATA                   0x1200
#define SIMLOCK_VALIDATE_REQUEST_EXTRA          0x1203

#define SIMLOCK_SUBOPERATION_UNLOCK             1
#define SIMLOCK_SUBOPERATION_REMOTE_RESPONSE    3
#define SIMLOCK_REMOTE_RESPONSE_LEVEL           7

//
// Response layout.
//

#define SIMLOCK_RSP_RETURN_CODE                 0x00
#define SIMLOCK_RSP_ACTIVE_FLAG                 0x04
#define SIMLOCK_RSP_SIM0_INVALID                0x08
#define SIMLOCK_RSP_SIM1_INVALID                0x09
#define SIMLOCK_RSP_NOT_UNLOCKED                0x0a
#define SIMLOCK_RSP_MULTI_SIM_WORD1             0x10
#define SIMLOCK_RSP_MULTI_SIM_WORD2             0x14
#define SIMLOCK_RSP_STATUS_1A                   0x1a
#define SIMLOCK_RSP_STATUS_1B                   0x1b
#define SIMLOCK_RSP_STATUS_1C                   0x1c
#define SIMLOCK_RSP_STATUS_1D                   0x1d
#define SIMLOCK_RSP_UNLOCKED_FLAG               0x1e
#define SIMLOCK_RSP_LOCK_INFO                   0x1f
#define SIMLOCK_RSP_STATUS_BLOCK0               0x30        // 8 bytes
#define SIMLOCK_RSP_STATUS_BLOCK1               0x54        // 9 bytes
#define SIMLOCK_RSP_LOCK_TYPE                   0x5d
#define SIMLOCK_RSP_SIM0_IMSI_LENGTH            0x60
#define SIMLOCK_RSP_SIM0_IMSI                   0x61
#define SIMLOCK_RSP_SIM1_IMSI_LENGTH            0xd1
#define SIMLOCK_RSP_SIM1_IMSI                   0xd2
#define SIMLOCK_RSP_UNLOCK_END_TIME             0x148
#define SIMLOCK_RSP_REMOTE_LENGTH               0x150
#define SIMLOCK_RSP_REMOTE_DATA                 0x152

#define SIMLOCK_RETURN_CODE_FAILED              0x80000000u
#define SIMLOCK_STATUS_BASE_FIRMWARE            100000
#define SIMLOCK_STATUS_BASE_VALIDATION          60000u

#define SIMLOCK_LOCK_TYPE_68                    0x68
#define SIMLOCK_LOCK_TYPE_69                    0x69

#define SIMLOCK_LEVEL_MIN                       1
#define SIMLOCK_LEVEL_MAX                       7
#define SIMLOCK_IDENTITY_SIZE                   26
#define SIMLOCK_ENCRYPTED_IMSI_MIN              112
#define SIMLOCK_KEYS_SIZE                       160
#define SIMLOCK_SIGNATURE_LONG                  262         // 2 + 256 + 4
#define SIMLOCK_SIGNATURE_SHORT                 134         // 128 + 2 + 4

//
// Error codes the original raises for local failures.
//

#define SIMLOCK_ERROR_REJECTED                  114
#define SIMLOCK_ERROR_HEAP                      115

namespace {

uint32_t word(const void *p)
{
    uint32_t value;

    memcpy(&value, p, sizeof(value));
    return value;
}

uint16_t halfword(const void *p)
{
    uint16_t value;

    memcpy(&value, p, sizeof(value));
    return value;
}

}

struct Simlock {
    LogContext log;
    Channel *channel;

    explicit Simlock(Channel *transport) : log("Simlock"), channel(transport) {}
    ~Simlock() {}
};

static_assert(offsetof(Simlock, channel) == sizeof(void *), "native borrowed channel");
static_assert(sizeof(NPETSEC_SIMLOCK_STATUS) == 48, "fixed DWORD status container");
static_assert(sizeof(NPETSEC_MULTI_SIM_RESULT) == 252, "fixed DWORD dual-SIM container");

//
// Original 0x2d44c.
//
static void simlock_execute(Simlock *self, const void *request, void *response)
{
    self->channel->vtable->execute(self->channel,
                                   DRIVER_COMMAND_SIMLOCK,
                                   request,
                                   SIMLOCK_REQUEST_SIZE,
                                   response,
                                   SIMLOCK_RESPONSE_SIZE);
}

//
// Original 0x2d380: a failed ReturnCode becomes 100000 + its low word.
//
static void simlock_check_result(uint32_t result)
{
    if (result & SIMLOCK_RETURN_CODE_FAILED) {
        char message[100];
        sprintf_s(message, "SimLock request failed, ReturnCode 0x%08x", result);
        throw Error(SIMLOCK_STATUS_BASE_FIRMWARE + (result & 0xffff), message);
    }
}

//
// Original 0x2d2f4: bounded copy of a firmware blob into the caller's
// buffer, publishing the copied length.  The original repeats the
// length-pointer test; callers validate the target first.
//
static void simlock_copy_output(void *target, uint32_t *length, const void *source, uint32_t count)
{
    if (!length || !source)
        throw Error(30002, "null pointer");

    if (*length < count)
        throw Error(30002, "target buffer too small");

    memcpy_s(target, *length, source, count);
    *length = count;
}

//
// Original 0x2dc10.  The end time is two wire DWORDs, not reinterpreted as
// a FILETIME.
//
static void simlock_get_unlock_end_time(Simlock *self, uint32_t *end_time)
{
    if (!end_time)
        throw Error(30002, "null pointer");

    unsigned char request[SIMLOCK_REQUEST_SIZE] = {}, response[SIMLOCK_RESPONSE_SIZE] = {};

    request[0] = SimlockOpGetUnlockEndTime;
    simlock_execute(self, request, response);
    simlock_check_result(word(response));

    memcpy(end_time, response + SIMLOCK_RSP_UNLOCK_END_TIME, 8);
}

//
// Original 0x2dcfc.
//
static void simlock_apply_remote_changes(Simlock *self, uint32_t changes)
{
    unsigned char request[SIMLOCK_REQUEST_SIZE] = {}, response[SIMLOCK_RESPONSE_SIZE] = {};

    request[0] = SimlockOpApplyRemoteChanges;
    memcpy(request + SIMLOCK_REQ_CHANGES, &changes, 4);

    simlock_execute(self, request, response);
    simlock_check_result(word(response));
}

//
// Original 0x2dda4.  The reply length is a firmware WORD the original
// trusts as is.
//
static void simlock_process_remote_response(Simlock *self, const void *input, uint32_t bytes,
                                            void *output, uint32_t *length)
{
    if (!input || !output || !length)
        throw Error(30002, "null pointer");

    if (bytes > SIMLOCK_REQ_REMOTE_DATA_SIZE)
        throw Error(30002, "invalid respLength");

    unsigned char request[SIMLOCK_REQUEST_SIZE] = {}, response[SIMLOCK_RESPONSE_SIZE] = {};

    request[0] = SimlockOpProcessRemoteResponse;
    request[SIMLOCK_REQ_SUBOPERATION] = SIMLOCK_SUBOPERATION_REMOTE_RESPONSE;
    request[SIMLOCK_REQ_LEVEL] = SIMLOCK_REMOTE_RESPONSE_LEVEL;

    uint16_t wire_length = static_cast<uint16_t>(bytes);
    memcpy(request + SIMLOCK_REQ_REMOTE_LENGTH, &wire_length, 2);
    memcpy_s(request + SIMLOCK_REQ_REMOTE_DATA, SIMLOCK_REQ_REMOTE_DATA_SIZE, input, bytes);

    simlock_execute(self, request, response);
    simlock_check_result(word(response));

    simlock_copy_output(output,
                        length,
                        response + SIMLOCK_RSP_REMOTE_DATA,
                        halfword(response + SIMLOCK_RSP_REMOTE_LENGTH));
}

//
// Original 0x2df14.  Capacity validation deliberately follows execution and
// the firmware status.
//
static void simlock_get_remote_request(Simlock *self, uint32_t selector, void *output, uint32_t *length)
{
    if (!output || !length)
        throw Error(30002, "null pointer");

    unsigned char request[SIMLOCK_REQUEST_SIZE] = {}, response[SIMLOCK_RESPONSE_SIZE] = {};

    request[0] = SimlockOpGetRemoteRequest;
    request[SIMLOCK_REQ_REMOTE_SELECTOR] = static_cast<unsigned char>(selector);

    simlock_execute(self, request, response);
    simlock_check_result(word(response));

    simlock_copy_output(output,
                        length,
                        response + SIMLOCK_RSP_REMOTE_DATA,
                        halfword(response + SIMLOCK_RSP_REMOTE_LENGTH));
}

//
// Original 0x2d54c: lock status query.  The ReturnCode is not checked; a
// typed transport exception keeps its code ("DIAGNOSTIC" is the original's
// wording, the request still goes through the security driver).
//
static void simlock_query_status(Simlock *self, void *response)
{
    unsigned char request[SIMLOCK_REQUEST_SIZE] = {};

    request[0] = SimlockOpQueryStatus;
    memset(response, 0, SIMLOCK_RESPONSE_SIZE);

    try {
        simlock_execute(self, request, response);
    } catch (TransportErrorCode error) {

        //
        // The EH table catches Sec::ErrorCodes, not Sec::Error transport
        // objects.
        //
        throw Error(static_cast<int32_t>(error), "Unable to run DIAGNOSTIC request.");
    }
}

//
// Original 0x2da84.
//
static void simlock_reset_to_locked(Simlock *self)
{
    unsigned char request[SIMLOCK_REQUEST_SIZE] = {}, response[SIMLOCK_RESPONSE_SIZE] = {};

    request[0] = SimlockOpResetToLocked;
    simlock_execute(self, request, response);
    simlock_check_result(word(response));
}

//
// Original 0x2e01c.  This tests response byte 4, not the sign of the
// ReturnCode DWORD.
//
static bool simlock_is_active(Simlock *self)
{
    unsigned char response[SIMLOCK_RESPONSE_SIZE];

    simlock_query_status(self, response);
    return response[SIMLOCK_RSP_LOCK_INFO] == 0 && response[SIMLOCK_RSP_ACTIVE_FLAG] < 0x80;
}

//
// Original 0x2e53c.  DWORD 0 is written before the lock info byte is
// validated, and bytes 41..43 of the status are never written.
//
static void simlock_get_status(Simlock *self, NPETSEC_SIMLOCK_STATUS *status)
{
    unsigned char response[SIMLOCK_RESPONSE_SIZE];

    simlock_query_status(self, response);

    status->words[0] = response[SIMLOCK_RSP_UNLOCKED_FLAG] == 0 ? 1 : 0;

    if (response[SIMLOCK_RSP_LOCK_INFO] > 1)
        throw Error(10001, "Unknown lock info response from secure driver.");

    status->words[1] = response[SIMLOCK_RSP_LOCK_INFO];
    status->words[2] = response[SIMLOCK_RSP_STATUS_1B];
    status->words[3] = response[SIMLOCK_RSP_STATUS_1A];
    status->words[4] = response[SIMLOCK_RSP_STATUS_1D];
    status->words[5] = response[SIMLOCK_RSP_STATUS_1C];
    memcpy(status->words + 6, response + SIMLOCK_RSP_STATUS_BLOCK0, 8);
    memcpy(status->words + 8, response + SIMLOCK_RSP_STATUS_BLOCK1, 9);

    status->words[11] = response[SIMLOCK_RSP_LOCK_TYPE] == SIMLOCK_LOCK_TYPE_68 ? 1 :
                        response[SIMLOCK_RSP_LOCK_TYPE] == SIMLOCK_LOCK_TYPE_69 ? 2 :
                                                                                 0;
}

//
// Original 0x2d678.
//
static uint32_t simlock_code_length(const char *text, uint32_t maximum)
{
    return text ? static_cast<uint32_t>(strnlen(text, maximum)) : 0;
}

//
// Original 0x2e0b8.  Only the low byte of the public level is checked; at
// most 20 code bytes are sent, without a terminator.
//
static void simlock_unlock(Simlock *self, uint8_t level, const char *code)
{
    if (level < SIMLOCK_LEVEL_MIN || level > SIMLOCK_LEVEL_MAX)
        throw Error(30002, "Invalid lock level.");

    if (!code)
        throw Error(30002, "unlockCode is null.");

    unsigned char request[SIMLOCK_REQUEST_SIZE] = {}, response[SIMLOCK_RESPONSE_SIZE] = {};

    request[0] = SimlockOpUnlock;
    request[SIMLOCK_REQ_SUBOPERATION] = SIMLOCK_SUBOPERATION_UNLOCK;
    request[SIMLOCK_REQ_LEVEL] = level;
    memcpy_s(request + SIMLOCK_REQ_UNLOCK_CODE,
             SIMLOCK_REQ_UNLOCK_CODE_SIZE,
             code,
             simlock_code_length(code, SIMLOCK_REQ_UNLOCK_CODE_SIZE));

    simlock_execute(self, request, response);
    simlock_check_result(word(response));

    if (response[SIMLOCK_RSP_NOT_UNLOCKED])
        throw Error(SIMLOCK_ERROR_REJECTED, "Not unlocked.");
}

//
// Original 0x2d4f4: a 26-byte identity record goes on the wire with its
// byte 0 moved to byte 9 and bytes 1..9 moved down by one.
//
static void simlock_pack_identity(unsigned char *target, const uint8_t *identity)
{
    target[9] = identity[0];
    memcpy(target, identity + 1, 9);
    memcpy(target + 10, identity + 10, 8);
    memcpy(target + 18, identity + 18, 8);
}

//
// Original 0x2d4b8.  The original ignores a memcpy_s failure and then
// publishes the firmware byte count.
//
static void simlock_copy_identity_output(void *target, uint32_t *length, const void *source, uint32_t count)
{
    if (count) {
        memcpy_s(target, *length, source, count);
        *length = count;
    } else {
        *length = 0;
    }
}

//
// Original 0x2e3dc: validate one SIM, returning its encrypted IMSI.
//
static void simlock_validate_sim(Simlock *self, const uint8_t *identity,
                                 void *output, uint32_t *length)
{
    if (!output)
        throw Error(30002, "encryptedImsi is null.");

    if (static_cast<int32_t>(*length) < SIMLOCK_ENCRYPTED_IMSI_MIN)
        throw Error(30002, "Encrypted IMSI buffer too small.");

    unsigned char request[SIMLOCK_REQUEST_SIZE] = {}, response[SIMLOCK_RESPONSE_SIZE] = {};

    request[0] = SimlockOpValidateSim;
    simlock_pack_identity(request + SIMLOCK_REQ_IDENTITY0, identity);

    simlock_execute(self, request, response);
    simlock_check_result(word(response));

    if (response[SIMLOCK_RSP_SIM0_INVALID])
        throw Error(SIMLOCK_ERROR_REJECTED, "SIM not valid.");

    simlock_copy_identity_output(output,
                                 length,
                                 response + SIMLOCK_RSP_SIM0_IMSI,
                                 response[SIMLOCK_RSP_SIM0_IMSI_LENGTH]);
}

//
// Original 0x2d6c0: validate SIM lock keys, signature and lock data.  The
// heap request is lock_bytes + 0x1203 bytes.  A 262-byte signature is
// {header(2), RSA-2048(256), info(4)}, a 134-byte one {RSA-1024(128),
// header(2), info(4)}.  A nonzero firmware status becomes 60000 + status.
//
static void simlock_validate_data(
    Simlock *self, const void *keys, uint32_t keys_bytes,
    const void *signature, uint32_t signature_bytes, const void *lock_data, uint32_t lock_bytes)
{
    unsigned char *request = 0;

    try {
        if (!keys || !keys_bytes || !signature || !signature_bytes || !lock_data || !lock_bytes)
            throw Error(30002, "Null parameters.");

        if (keys_bytes != SIMLOCK_KEYS_SIZE)
            throw Error(30002, "Invalid keys length.");

        const uint32_t bytes = lock_bytes + SIMLOCK_VALIDATE_REQUEST_EXTRA;

        request = static_cast<unsigned char *>(HeapAlloc(GetProcessHeap(), 0, bytes));
        if (!request)
            throw Error(SIMLOCK_ERROR_HEAP, "Heap alloc failed.");

        memset(request, 0, bytes);

        unsigned char response[SIMLOCK_RESPONSE_SIZE] = {};

        request[0] = SimlockOpValidateData;
        memcpy_s(request + SIMLOCK_REQ_KEYS, SIMLOCK_KEYS_SIZE, keys, SIMLOCK_KEYS_SIZE);

        const unsigned char *sign = static_cast<const unsigned char *>(signature);

        if (signature_bytes == SIMLOCK_SIGNATURE_LONG) {
            memcpy(request + SIMLOCK_REQ_SIGNATURE_HEADER, sign, 2);
            memcpy_s(request + SIMLOCK_REQ_SIGNATURE, SIMLOCK_REQ_SIGNATURE_SIZE, sign + 2, 256);
            memcpy_s(request + SIMLOCK_REQ_SIGNATURE_INFO, 4, sign + 258, 4);

        } else if (signature_bytes == SIMLOCK_SIGNATURE_SHORT) {
            memcpy_s(request + SIMLOCK_REQ_SIGNATURE, SIMLOCK_REQ_SIGNATURE_SIZE, sign, 128);
            memcpy(request + SIMLOCK_REQ_SIGNATURE_HEADER, sign + 128, 2);
            memcpy_s(request + SIMLOCK_REQ_SIGNATURE_INFO, 4, sign + 130, 4);

        } else {
            throw Error(30002, "Invalid signature length.");
        }

        const uint16_t wire_bytes = static_cast<uint16_t>(lock_bytes);
        memcpy(request + SIMLOCK_REQ_LOCK_LENGTH, &wire_bytes, 2);
        memcpy_s(request + SIMLOCK_REQ_LOCK_DATA, lock_bytes, lock_data, lock_bytes);

        self->channel->vtable->execute(self->channel,
                                       DRIVER_COMMAND_SIMLOCK,
                                       request,
                                       bytes,
                                       response,
                                       sizeof(response));

        const uint32_t status = word(response);
        if (status)
            throw Error(static_cast<int32_t>(status + SIMLOCK_STATUS_BASE_VALIDATION), "Simlock data not valid.");

        HeapFree(GetProcessHeap(), 0, request);

    } catch (TransportErrorCode code) {
        HeapFree(GetProcessHeap(), 0, request);
        throw Error(static_cast<int32_t>(code), "Unable to validate simlock data.");
    }

    //
    // Quirk: the original enum-only catch does not release the heap packet
    // on Error objects.
    //
}

//
// Original 0x2e23c.  Unlike single-SIM validation, a failing firmware
// status is reported in the result rather than thrown.  The caller
// supplies the IMSI capacities in words[32] and words[62].
//
static void simlock_validate_multi_sim(Simlock *self, const uint8_t *identities,
                                       NPETSEC_MULTI_SIM_RESULT *result)
{
    unsigned char request[SIMLOCK_REQUEST_SIZE] = {}, response[SIMLOCK_RESPONSE_SIZE] = {};

    request[0] = SimlockOpValidateSim;
    simlock_pack_identity(request + SIMLOCK_REQ_IDENTITY0, identities);
    simlock_pack_identity(request + SIMLOCK_REQ_IDENTITY1, identities + SIMLOCK_IDENTITY_SIZE);

    simlock_execute(self, request, response);

    result->words[0] = word(response);
    result->words[1] = word(response + SIMLOCK_RSP_MULTI_SIM_WORD1);
    result->words[2] = word(response + SIMLOCK_RSP_MULTI_SIM_WORD2);

    if (!(word(response) & SIMLOCK_RETURN_CODE_FAILED)) {
        if (!response[SIMLOCK_RSP_SIM0_INVALID]) {
            result->words[3] = 1;
            simlock_copy_identity_output(result->words + 4,
                                         result->words + 32,
                                         response + SIMLOCK_RSP_SIM0_IMSI,
                                         response[SIMLOCK_RSP_SIM0_IMSI_LENGTH]);
        }

        if (!response[SIMLOCK_RSP_SIM1_INVALID]) {
            result->words[33] = 1;
            simlock_copy_identity_output(result->words + 34,
                                         result->words + 62,
                                         response + SIMLOCK_RSP_SIM1_IMSI,
                                         response[SIMLOCK_RSP_SIM1_IMSI_LENGTH]);
        }
    }
}

//
// Temporary-unlock expiration notifications.
//
// Command 0x48 (IOCTL 0x9c412524, MmoSecSimlockNotification GeneralRequest)
// carries a fixed 12-byte request {DWORD operation, DWORD argument0,
// DWORD argument1}; unused argument words are zeroed and there is no reply.
//

enum SimlockNotificationOperation : uint32_t {
    SimlockNotificationRegister = 1,
    SimlockNotificationUnregister = 2,
    SimlockNotificationNotifyBeforeExpiry = 3
};

//
// Original 0x2d3e8.
//
static void simlock_notification_request(Simlock *self, const uint32_t (&request)[3])
{
    self->channel->vtable->execute(self->channel,
                                   DRIVER_COMMAND_SIMLOCK_NOTIFICATION,
                                   request,
                                   sizeof(request),
                                   0,
                                   0);
}

//
// Original 0x2db6c (register), 0x2db1c (unregister), 0x2dbbc (notify).
//
static void simlock_notification(Simlock *self, uint32_t operation, uint32_t argument0,
                                 uint32_t argument1)
{
    const uint32_t request[3] = {operation, argument0, argument1};

    simlock_notification_request(self, request);
}

//
// SIMLOCK ASED payload layout: bytes 0..1 and 2..5 are signature header
// fields, 6..0xa5 the 160-byte key blob and 0xba.. the RSA signature
// (256 bytes for a 0x1ba-byte payload, 128 bytes for 0x13a).
//

#define SIMLOCK_ASED_LONG                       0x1ba
#define SIMLOCK_ASED_SHORT                      0x13a
#define SIMLOCK_ASED_KEYS                       6
#define SIMLOCK_ASED_KEYS_SIZE                  0xa0
#define SIMLOCK_ASED_SIGNATURE                  0xba

#define SIMLOCK_DPP_KEYS                        "\\MMO\\simlock\\keys"
#define SIMLOCK_DPP_SIGNATURE_SHORT             "\\MMO\\simlock\\sign"
#define SIMLOCK_DPP_SIGNATURE_LONG              "\\MMO\\simlock\\sign2"
#define SIMLOCK_DPP_LOCK                        "\\MMO\\simlock\\lock"

//
// Original 0x2e6e4: SIMLOCK ASED payload (in the Simlock context created by
// the ASED dispatcher).  The signature is reassembled in the layout
// simlock_validate_data expects, the data is validated by the driver and
// the keys, signature and lock data are stored in the DPP.
//
void simlock_store_ased(Channel *channel, const unsigned char *payload, uint32_t length,
                        const void *lock_data, uint32_t lock_length)
{
    Simlock context(channel);
    const unsigned char *keys = payload + SIMLOCK_ASED_KEYS;

    if (length == SIMLOCK_ASED_LONG) {
        unsigned char signature[SIMLOCK_SIGNATURE_LONG];

        memset(signature, 0, sizeof(signature));
        signature[0] = payload[0];
        signature[1] = payload[1];
        memcpy_s(signature + 2, 0x100, payload + SIMLOCK_ASED_SIGNATURE, 0x100);
        memcpy_s(signature + 0x102, 4, payload + 2, 4);

        simlock_validate_data(&context, keys, SIMLOCK_ASED_KEYS_SIZE, signature, sizeof(signature),
                              lock_data, lock_length);

        LogContext dpp("Dpp");
        dpp_write(channel, SIMLOCK_DPP_KEYS, keys, SIMLOCK_ASED_KEYS_SIZE, DppWriteReplace);
        dpp_write(channel, SIMLOCK_DPP_SIGNATURE_LONG, signature, sizeof(signature), DppWriteReplace);
        dpp_write(channel, SIMLOCK_DPP_LOCK, lock_data, lock_length, DppWriteReplace);
        return;
    }

    if (length != SIMLOCK_ASED_SHORT) {
        throw Error(30002, "Unexpected size of simlock 3 ased data message.");
    }

    unsigned char signature[SIMLOCK_SIGNATURE_SHORT];

    memset(signature, 0, sizeof(signature));
    memcpy_s(signature, 0x80, payload + SIMLOCK_ASED_SIGNATURE, 0x80);
    signature[0x80] = payload[0];
    signature[0x81] = payload[1];
    memcpy_s(signature + 0x82, 4, payload + 2, 4);

    simlock_validate_data(&context, keys, SIMLOCK_ASED_KEYS_SIZE, signature, sizeof(signature),
                          lock_data, lock_length);

    LogContext dpp("Dpp");
    dpp_write(channel, SIMLOCK_DPP_KEYS, keys, SIMLOCK_ASED_KEYS_SIZE, DppWriteReplace);
    dpp_write(channel, SIMLOCK_DPP_SIGNATURE_SHORT, signature, sizeof(signature), DppWriteReplace);
    dpp_write(channel, SIMLOCK_DPP_LOCK, lock_data, lock_length, DppWriteReplace);
}

}

using namespace npetsec;

//
// Original 0x1784c.
//
extern "C" NPETSEC_STATUS NPETSEC_SimlockRegisterUnlockExpirationNotification(uint32_t argument)
{
    return boundary([&]() {
        enter_export("NPETSEC_SimlockRegisterUnlockExpirationNotification");

        Simlock context(g_channel);
        simlock_notification(&context, SimlockNotificationRegister, argument, 0);
    });
}

//
// Original 0x17770.
//
extern "C" NPETSEC_STATUS NPETSEC_SimlockUnregisterUnlockExpirationNotification(uint32_t argument)
{
    return boundary([&]() {
        enter_export("NPETSEC_SimlockUnregisterUnlockExpirationNotification");

        Simlock context(g_channel);
        simlock_notification(&context, SimlockNotificationUnregister, argument, 0);
    });
}

//
// Original 0x17928.
//
extern "C" NPETSEC_STATUS NPETSEC_SimlockNotifyBeforeTemporaryUnlockExpires(
    uint32_t argument0, uint32_t argument1)
{
    return boundary([&]() {
        enter_export("NPETSEC_SimlockNotifyBeforeTemporaryUnlockExpires");

        Simlock context(g_channel);
        simlock_notification(&context, SimlockNotificationNotifyBeforeExpiry, argument0, argument1);
    });
}

//
// Original 0x17a04.
//
extern "C" NPETSEC_STATUS NPETSEC_SimlockGetTemporaryUnlockEndTime(uint32_t end_time[2])
{
    return boundary([&]() {
        enter_export("NPETSEC_SimlockGetTemporaryUnlockEndTime");

        Simlock context(g_channel);
        simlock_get_unlock_end_time(&context, end_time);
    });
}

//
// Original 0x17ae0.
//
extern "C" NPETSEC_STATUS NPETSEC_SimlockApplyRemoteUnlockChanges(uint32_t changes)
{
    return boundary([&]() {
        enter_export("NPETSEC_SimlockApplyRemoteUnlockChanges");

        Simlock context(g_channel);
        simlock_apply_remote_changes(&context, changes);
    });
}

//
// Original 0x17bbc.
//
extern "C" NPETSEC_STATUS NPETSEC_SimlockProcessRemoteUnlockResponse(
    const void *input, uint32_t bytes, void *output, uint32_t *length)
{
    return boundary([&]() {
        enter_export("NPETSEC_SimlockProcessRemoteUnlockResponse");

        Simlock context(g_channel);
        simlock_process_remote_response(&context, input, bytes, output, length);
    });
}

//
// Original 0x17ca8.
//
extern "C" NPETSEC_STATUS NPETSEC_SimlockGetRemoteUnlockRequest(
    uint32_t selector, void *output, uint32_t *length)
{
    return boundary([&]() {
        enter_export("NPETSEC_SimlockGetRemoteUnlockRequest");

        Simlock context(g_channel);
        simlock_get_remote_request(&context, selector, output, length);
    });
}

//
// Original 0x1769c.
//
extern "C" NPETSEC_STATUS NPETSEC_SimlockResetToLocked(void)
{
    return boundary([&]() {
        enter_export("NPETSEC_SimlockResetToLocked");

        Simlock context(g_channel);
        simlock_reset_to_locked(&context);
    });
}

//
// Original 0x180c8.
//
extern "C" NPETSEC_STATUS NPETSEC_GetSimlockStatus(NPETSEC_SIMLOCK_STATUS *status)
{
    return boundary([&]() {
        enter_export("NPETSEC_GetSimlockStatus");

        if (!status)
            throw Error(30002, "simlockStatus is null.");

        Simlock context(g_channel);
        simlock_get_status(&context, status);
    });
}

//
// Original 0x181c8.
//
extern "C" NPETSEC_STATUS NPETSEC_IsSimlockActive(uint32_t *active)
{
    return boundary([&]() {
        enter_export("NPETSEC_IsSimlockActive");

        if (!active)
            throw Error(30002, "isActive is null.");

        Simlock context(g_channel);
        *active = simlock_is_active(&context) ? 1 : 0;
    });
}

//
// Original 0x17d88.
//
extern "C" NPETSEC_STATUS NPETSEC_UnlockSimlock(uint32_t level, const char *code)
{
    return boundary([&]() {
        enter_export("NPETSEC_UnlockSimlock");

        Simlock context(g_channel);
        simlock_unlock(&context, static_cast<uint8_t>(level), code);
    });
}

//
// Original 0x17f70.
//
extern "C" NPETSEC_STATUS NPETSEC_ValidateSim(
    const uint8_t identity[26], void *output, uint32_t *length)
{
    return boundary([&]() {
        enter_export("NPETSEC_ValidateSim");

        if (!output)
            throw Error(30002, "encryptedImsi is null.");

        if (!length)
            throw Error(30002, "encryptedImsiLength is null.");

        if (static_cast<int32_t>(*length) < SIMLOCK_ENCRYPTED_IMSI_MIN)
            throw Error(30002, "Too small encrypted IMSI buffer.");

        Simlock context(g_channel);
        simlock_validate_sim(&context, identity, output, length);
    });
}

//
// Original 0x17e68.
//
extern "C" NPETSEC_STATUS NPETSEC_ValidateMultiSim(
    const uint8_t identities[52], NPETSEC_MULTI_SIM_RESULT *result)
{
    return boundary([&]() {
        enter_export("NPETSEC_ValidateMultiSim");

        if (!identities || !result)
            throw Error(30002, "Missing arg.");

        Simlock context(g_channel);
        simlock_validate_multi_sim(&context, identities, result);
    });
}

//
// Original 0x1e60c.
//
extern "C" NPETSEC_STATUS NPETSEC_ValidateAllSimlockData(
    const void *keys, uint32_t keys_bytes, const void *signature, uint32_t signature_bytes,
    const void *lock_data, uint32_t lock_bytes)
{
    return boundary([&]() {
        enter_export("NPETSEC_ValidateAllSimlockData");

        if (!keys || !keys_bytes)
            throw Error(30002, "keys is null.");

        if (!signature || !signature_bytes)
            throw Error(30002, "sign is null.");

        if (!lock_data || !lock_bytes)
            throw Error(30002, "lock is null.");

        Simlock context(g_channel);
        simlock_validate_data(&context, keys, keys_bytes, signature, signature_bytes, lock_data, lock_bytes);
    });
}
