//
// npetsec.h
//
// Public interface of npetsec.dll: the exported NPETSEC_* functions and
// the containers they exchange.
//

#ifndef NPETSEC_RECOVERED_H
#define NPETSEC_RECOVERED_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

//
// Every NPETSEC_STATUS export returns 0 on success or the failure status,
// which is also recorded for NPETSEC_LastError / NPETSEC_LastErrorStr.
//

typedef int32_t NPETSEC_STATUS;

typedef struct NPETSEC_VERSION {
    int32_t major;
    int32_t minor;
    int32_t build;
    int32_t revision;
} NPETSEC_VERSION;

/* Reconstruction containers, not recovered original SDK type names. */
typedef struct NPETSEC_SIMLOCK_STATUS {
    uint32_t words[12];
} NPETSEC_SIMLOCK_STATUS;

typedef struct NPETSEC_MULTI_SIM_RESULT {
    uint32_t words[63];
} NPETSEC_MULTI_SIM_RESULT;

//
// Library initialization, teardown and configuration access mode (CAM).
//

void NPETSEC_Deinit(void);
NPETSEC_STATUS NPETSEC_GetConfigAccessMode(int32_t *mode);
NPETSEC_STATUS NPETSEC_GetSupportedSecurityLevel(uint32_t *level);
NPETSEC_STATUS NPETSEC_Init(const char *logfile);
NPETSEC_STATUS NPETSEC_InitSuppressedLogging(const char *logfile);
NPETSEC_STATUS NPETSEC_SetConfigAccessMode(int32_t mode);
NPETSEC_STATUS NPETSEC_SetConfigAccessModeExternal(int32_t mode);

//
// Version, last error, logging and buffer utilities.
//

NPETSEC_STATUS NPETSEC_FreeBuffer(void **buffer);
int32_t NPETSEC_LastError(void);
const char *NPETSEC_LastErrorStr(void);
NPETSEC_STATUS NPETSEC_ParseVersionString(const char *text, NPETSEC_VERSION *version);
const char *NPETSEC_ReadVersion(void);
NPETSEC_STATUS NPETSEC_SetDriverLogging(int32_t enabled);
NPETSEC_STATUS NPETSEC_SetVerboseLogging(int32_t enabled);
/* Original spills four incoming registers but never reads any argument. */
NPETSEC_STATUS NPETSEC_ValidateSimlockData(void);

//
// File copy.
//

NPETSEC_STATUS NPETSEC_CopyFile(const char *source, const char *target);

//
// RPMB, random data and security level.
//

NPETSEC_STATUS NPETSEC_GetRandomData(void *buffer, uint32_t length);
NPETSEC_STATUS NPETSEC_RpmbSecPartitionCreate(void);
NPETSEC_STATUS NPETSEC_RpmbSecRead(int32_t id, void *buffer, uint32_t *length);
NPETSEC_STATUS NPETSEC_RpmbSecWrite(int32_t id, const void *buffer, uint32_t length);

//
// Terminal response.
//

NPETSEC_STATUS NPETSEC_GetTerminalResponse(uint8_t selection, const void *mask16,
                                         const void *challenge136, void *buffer, uint32_t *length);
NPETSEC_STATUS NPETSEC_GetTerminalResponseSize(uint8_t selection, const void *mask16,
                                             uint32_t *length);

//
// Security (SSM) mode.
//

NPETSEC_STATUS NPETSEC_GetSecurityMode(uint32_t *mode);
NPETSEC_STATUS NPETSEC_SetSecurityMode(int32_t mode);

//
// UEFI secure boot certificate states.
//

NPETSEC_STATUS NPETSEC_GetUefiCertStates(uint32_t states[5]);

//
// Permanent storage items and feature bits.
//

NPETSEC_STATUS NPETSEC_GetFeatureBitMask(uint8_t mask[8]);
NPETSEC_STATUS NPETSEC_FeatureBitSet(int32_t bit);
NPETSEC_STATUS NPETSEC_PermanentDataItemSize(int32_t item, uint32_t *bytes);
NPETSEC_STATUS NPETSEC_PermanentDataItemRead(int32_t item, void *data, uint32_t *bytes);
NPETSEC_STATUS NPETSEC_PermanentDataItemWrite(int32_t item, const void *data, uint32_t bytes);

//
// Production data (product.dat in the DPP).
//

NPETSEC_STATUS NPETSEC_GetProductionData(int32_t item, char *value);
NPETSEC_STATUS NPETSEC_SetProductionData(int32_t item, const char *value);
NPETSEC_STATUS NPETSEC_SetProductionDataUnchecked(int32_t item, const char *value);

//
// DPP items.
//

NPETSEC_STATUS NPETSEC_DppItemRead(int32_t identifier, uint32_t offset, void *output, uint32_t length);
NPETSEC_STATUS NPETSEC_DppItemSize(int32_t identifier, uint32_t *length);
NPETSEC_STATUS NPETSEC_DppItemAppend(int32_t identifier, const void *input, uint32_t length);
NPETSEC_STATUS NPETSEC_DppItemWrite(int32_t identifier, const void *input, uint32_t length);
NPETSEC_STATUS NPETSEC_DppItemDelete(int32_t identifier);

//
// DPP initial population.
//

NPETSEC_STATUS NPETSEC_DppInitialize(const char *source_path, uint32_t *copy_count);

//
// Label software and MDCL version stamps.
//

NPETSEC_STATUS NPETSEC_StampLabelSwVersion(const void *panel_version, const void *label_version);
NPETSEC_STATUS NPETSEC_StampMdclVersion(const char *panel_version, const char *label_version);

//
// Security log files.
//

NPETSEC_STATUS NPETSEC_DeleteSecurityLogFile(int32_t selector);
NPETSEC_STATUS NPETSEC_GetSecurityLogFileSize(int32_t selector, uint32_t *size);
NPETSEC_STATUS NPETSEC_ReadSecurityLogFile(int32_t selector, void *output, uint32_t *size,
                                          uint32_t offset, uint32_t *eof);

//
// OTP / eFuse identities and device variants.
//

NPETSEC_STATUS NPETSEC_IsDeviceVariant(int32_t identifier, uint32_t *present);
NPETSEC_STATUS NPETSEC_SetDeviceVariant(int32_t identifier, int32_t enabled);
NPETSEC_STATUS NPETSEC_ReadChipSerialNumber(uint32_t *number);
NPETSEC_STATUS NPETSEC_ReadChipId(uint16_t *identifier);
NPETSEC_STATUS NPETSEC_ReadFeatureId(uint8_t *identifier);
NPETSEC_STATUS NPETSEC_ReadJtagId(uint32_t *identifier);
NPETSEC_STATUS NPETSEC_ReadPublicId(uint8_t identifier[20]);
NPETSEC_STATUS NPETSEC_GetSecureSwVersion(char version[129]);
NPETSEC_STATUS NPETSEC_ReadSecFea(void *data, uint32_t *length);
NPETSEC_STATUS NPETSEC_ReadSecFeaSize(uint32_t *length);
NPETSEC_STATUS NPETSEC_GetAsicIdValue(uint32_t *identifier);

//
// PSN, chip-specific data, self test and irreversible eFuse burns.
//

NPETSEC_STATUS NPETSEC_ReadPsnEfuse(char *psn, uint32_t capacity);
NPETSEC_STATUS NPETSEC_WritePsnEfuse(const char *psn);
NPETSEC_STATUS NPETSEC_DoRamEfuseOp(int32_t operation);
NPETSEC_STATUS NPETSEC_ReadChipSpecificData(void **data, uint32_t *length);
NPETSEC_STATUS NPETSEC_SecuritySelftest(uint8_t results[8], uint32_t *passed);
NPETSEC_STATUS NPETSEC_PermanentlyBurnFinalConfig(void);
NPETSEC_STATUS NPETSEC_PermanentlyBurnEfuseMode(int32_t mode);
NPETSEC_STATUS NPETSEC_PermanentlyBurnChipSpecificData(const void *data, uint32_t bytes);
NPETSEC_STATUS NPETSEC_PermanentlyBurnRootKeyHash(const void *data, uint32_t bytes);

//
// Platform queries: anti-theft, FFU options, production done, manufacturing data.
//

NPETSEC_STATUS NPETSEC_AntiTheftUefiVarExists(uint32_t *exists);
NPETSEC_STATUS NPETSEC_GetFfuConfigOptions(uint32_t *options);
NPETSEC_STATUS NPETSEC_IsProductionDone(uint32_t *state);
NPETSEC_STATUS NPETSEC_ReadManufacturingData(uint8_t data[500]);
NPETSEC_STATUS NPETSEC_WriteManufacturingData(const uint8_t data[500]);
/* Clears the given FFU configuration option bits (bit 0: "WriteNvi: Full"). */
NPETSEC_STATUS NPETSEC_ClearFfuConfigOptions(uint32_t options);

//
// Registry items written by the driver.
//

/* Registry items 0/1 raw bytes, 2/3 UTF-8 text (sent as UTF-16). */
NPETSEC_STATUS NPETSEC_RegItemValueWrite(int32_t item, const char *data, uint32_t length);

//
// Crypto self test.
//

NPETSEC_STATUS NPETSEC_ExecuteCryptoTest(
    uint32_t selector0, uint32_t selector1, uint32_t selector2,
    const void *input, uint32_t input_bytes, void *output,
    uint32_t *output_bytes, uint32_t *result);

//
// Software download (SWD) service.
//

NPETSEC_STATUS NPETSEC_Swd(int32_t service_type, uint32_t *result);

//
// Battery level.
//

NPETSEC_STATUS NPETSEC_GetRemainingBatteryLevel(uint32_t *level);

//
// Reboot and file-system flush.
//

NPETSEC_STATUS NPETSEC_FlushFilesystems(void);
NPETSEC_STATUS NPETSEC_RebootDevice(int32_t mode, int32_t method);
NPETSEC_STATUS NPETSEC_RebootDeviceSkipFlush(int32_t mode, int32_t method);

//
// Hardware and customer certificates.
//

NPETSEC_STATUS NPETSEC_ImportCcCertificate(const void *certificate, uint32_t length);
NPETSEC_STATUS NPETSEC_ImportHwCertificate(const void *certificate, uint32_t length);

//
// R&D certificate (RDC).
//

NPETSEC_STATUS NPETSEC_DeactivateRdCertificate(void);
NPETSEC_STATUS NPETSEC_DeleteRdCertificate(void);
NPETSEC_STATUS NPETSEC_RdcPhoneReq(uint8_t *is_rd_phone);
NPETSEC_STATUS NPETSEC_RdcDebugInfoGet(int32_t selection, uint32_t *debug_info);
NPETSEC_STATUS NPETSEC_ImportRdCertificate(const void *certificate, uint32_t length);

//
// NPC (identity) certificate and identities: IMEI, MEID, BT and WLAN addresses.
//

NPETSEC_STATUS NPETSEC_ImportNpCertificate(const void *certificate, uint32_t length);
NPETSEC_STATUS NPETSEC_QcImportNpCertificate(const void *certificate, uint32_t length);
NPETSEC_STATUS NPETSEC_QcProvisionNpCertificate(void);
NPETSEC_STATUS NPETSEC_QcValidateNpCertificate(uint32_t *valid);
NPETSEC_STATUS NPETSEC_ReadBtId(uint8_t *address);
NPETSEC_STATUS NPETSEC_ReadImeiRaw(uint8_t *imei);
NPETSEC_STATUS NPETSEC_ReadImeiRawEx(uint32_t index, uint8_t *imei);
NPETSEC_STATUS NPETSEC_ReadImeiStr(char *text);
NPETSEC_STATUS NPETSEC_ReadImeiStrEx(uint32_t index, char *text);
NPETSEC_STATUS NPETSEC_ReadMeidRaw(uint8_t *meid);
NPETSEC_STATUS NPETSEC_ReadMeidStr(char *text);
NPETSEC_STATUS NPETSEC_ReadWlanId(uint32_t index, uint8_t *address);

//
// OBC requests and SKAE certificate.
//

/* OBC request for PA selection 0..7; *response_length is capacity in, length out. */
NPETSEC_STATUS NPETSEC_ObcRequest(uint32_t selection, const void *input, uint32_t input_length,
                                  void *response, uint32_t *response_length);
NPETSEC_STATUS NPETSEC_ObcSkaeCertCreate(void *certificate, uint32_t *length);
NPETSEC_STATUS NPETSEC_ObcSkaeCertSize(uint32_t *length);

//
// Service tags.
//

NPETSEC_STATUS NPETSEC_ReadServiceTag(
    const void *backend_data, uint32_t backend_length, void *tag, uint32_t *length);
NPETSEC_STATUS NPETSEC_ReadServiceTagSize(uint32_t selector, uint32_t *length);
NPETSEC_STATUS NPETSEC_ReadServiceTag3(
    const void *backend_data, uint32_t backend_length, void *tag, uint32_t *length);
NPETSEC_STATUS NPETSEC_ReadServiceTag3Size(uint32_t selector, uint32_t *length);

//
// MirrorLink signatures.
//

NPETSEC_STATUS NPETSEC_GetMirLinkSignDigestResult(
    uint16_t parameter0, uint8_t parameter1, uint8_t parameter2, uint32_t parameter3, const void *digest_info, const void *digest, void *result, uint32_t *result_length);
NPETSEC_STATUS NPETSEC_GetMirLinkSignDigestResultSize(
    uint16_t, uint8_t, uint8_t, uint32_t, const void *, const void *, uint32_t *size);

//
// ASED import.
//

NPETSEC_STATUS NPETSEC_ImportAsed(
    const void *data, uint32_t length, const void *lock_data, uint32_t lock_length);
NPETSEC_STATUS NPETSEC_ImportMirlinkAsed(const void *data, uint32_t length);
NPETSEC_STATUS NPETSEC_ImportPVKAsed(const void *data, uint32_t length);
NPETSEC_STATUS NPETSEC_ReImportHdcp2Ased(uint32_t reimport_receiver);
NPETSEC_STATUS NPETSEC_ReImportQcDeviceSwKeysAsed();

//
// SSD key store.
//

NPETSEC_STATUS NPETSEC_QcProvisionSsdKeyStore(const void *key_store, uint32_t length);

//
// SSD partition hash.
//

/* SSD partition SHA-1 against DPP item 18; a missing item reports valid. */
NPETSEC_STATUS NPETSEC_ValidateSsdHash(uint32_t *valid);
NPETSEC_STATUS NPETSEC_ProvisionSsdHash(void);

//
// SuperDongle authentication.
//

NPETSEC_STATUS NPETSEC_SuperDongleGetSessionTimeout(uint32_t *timeout);
NPETSEC_STATUS NPETSEC_SuperDongleCloseTunnel(void);
NPETSEC_STATUS NPETSEC_SuperDongleReleaseResponse(void *response);
NPETSEC_STATUS NPETSEC_SuperDongleStatus(void **response, uint32_t *bytes);
NPETSEC_STATUS NPETSEC_SuperDongleAuthInit(void **response, uint32_t *bytes);
NPETSEC_STATUS NPETSEC_SuperDongleVerify(
    const void *request, uint32_t request_bytes, void **response, uint32_t *bytes);
NPETSEC_STATUS NPETSEC_SuperDongleAuthenticate(
    const void *request, uint32_t request_bytes, void **response, uint32_t *bytes);

//
// SIM lock.
//

/* Firmware timestamp: two little-endian 32-bit words, not a native time type. */
NPETSEC_STATUS NPETSEC_SimlockGetTemporaryUnlockEndTime(uint32_t end_time[2]);
NPETSEC_STATUS NPETSEC_SimlockApplyRemoteUnlockChanges(uint32_t changes);
NPETSEC_STATUS NPETSEC_SimlockProcessRemoteUnlockResponse(
    const void *input, uint32_t bytes, void *output, uint32_t *length);
NPETSEC_STATUS NPETSEC_SimlockGetRemoteUnlockRequest(
    uint32_t selector, void *output, uint32_t *length);
NPETSEC_STATUS NPETSEC_SimlockResetToLocked(void);
NPETSEC_STATUS NPETSEC_GetSimlockStatus(NPETSEC_SIMLOCK_STATUS *status);
NPETSEC_STATUS NPETSEC_IsSimlockActive(uint32_t *active);
NPETSEC_STATUS NPETSEC_UnlockSimlock(uint32_t level, const char *code);
NPETSEC_STATUS NPETSEC_ValidateSim(const uint8_t identity[26], void *output, uint32_t *length);
/* Caller supplies two 26-byte identities and capacities in words[32]/words[62]. */
NPETSEC_STATUS NPETSEC_ValidateMultiSim(
    const uint8_t identities[52], NPETSEC_MULTI_SIM_RESULT *result);
NPETSEC_STATUS NPETSEC_ValidateAllSimlockData(
    const void *keys, uint32_t keys_bytes, const void *signature, uint32_t signature_bytes,
    const void *lock_data, uint32_t lock_bytes);
NPETSEC_STATUS NPETSEC_SimlockRegisterUnlockExpirationNotification(uint32_t value);
NPETSEC_STATUS NPETSEC_SimlockUnregisterUnlockExpirationNotification(uint32_t value);
NPETSEC_STATUS NPETSEC_SimlockNotifyBeforeTemporaryUnlockExpires(uint32_t value0, uint32_t value1);

//
// SIM ICCID (QMI UIM).
//

NPETSEC_STATUS NPETSEC_ReadSimIccId(uint32_t card, uint8_t *iccid);
NPETSEC_STATUS NPETSEC_ReadSimIccIdStr(uint32_t card, char *text);

//
// Modem readiness and mode (DIAG).
//

NPETSEC_STATUS NPETSEC_QcWaitForModemReady(uint32_t timeout);
NPETSEC_STATUS NPETSEC_QcModemModeSet(uint16_t mode);

//
// Modem EFS files (DIAG EFS2).
//

NPETSEC_STATUS NPETSEC_QcEfsFileDelete(const char *file_name);
NPETSEC_STATUS NPETSEC_QcEfsGetFileSize(const char *file_name, uint32_t *size);
NPETSEC_STATUS NPETSEC_QcEfsItemFileWrite(const char *file_name, const void *data, uint32_t data_length);
NPETSEC_STATUS NPETSEC_QcEfsItemFileRead(const char *file_name, void *data, uint32_t *data_length);
NPETSEC_STATUS NPETSEC_QcEfsFileRead(const char *file_name, void *data, uint32_t *data_length);
NPETSEC_STATUS NPETSEC_QcEfsFileWrite(const char *file_name, const void *data, uint32_t data_length);
NPETSEC_STATUS NPETSEC_QcEfsDataFileRead(const char *file_name, void *data, uint32_t *data_length);
NPETSEC_STATUS NPETSEC_QcEfsDataFileWrite(const char *file_name, const void *data, uint32_t data_length);

//
// Modem NV items (DIAG).
//

NPETSEC_STATUS NPETSEC_QcNvItemRead(uint32_t item, uint32_t context, void *data, uint32_t *data_length);
NPETSEC_STATUS NPETSEC_QcNvItemIndexedRead(
    uint32_t item, uint32_t context, uint8_t index, uint8_t *data, uint32_t *data_length);
NPETSEC_STATUS NPETSEC_QcNvItemWrite(uint32_t item, uint32_t context, const void *data, uint32_t data_length);
NPETSEC_STATUS NPETSEC_QcSubscriptionNvItemRead(
    uint32_t item, const uint16_t *subscription, void *data, uint32_t *data_length);
NPETSEC_STATUS NPETSEC_QcSubscriptionNvItemIndexedRead(
    uint32_t item, const uint16_t *subscription, uint8_t index, uint8_t *data, uint32_t *data_length);
NPETSEC_STATUS NPETSEC_QcSubscriptionNvItemWrite(
    uint32_t item, const uint16_t *subscription, const void *data, uint32_t data_length);

//
// CDMA secrets and PR list.
//

/* CDMA secrets: OTKSL/SPC are six digits (getters NUL-terminate, 7 bytes); A-key is 8 bytes for NAM 0/1. */
NPETSEC_STATUS NPETSEC_QcNvSetOtksl(const void *code);
NPETSEC_STATUS NPETSEC_QcNvGetOtkslExternal(char *code);
NPETSEC_STATUS NPETSEC_QcNvSetAkey(uint8_t nam, const void *akey);
NPETSEC_STATUS NPETSEC_QcNvGetAkeyExternal(uint8_t nam, void *akey);
NPETSEC_STATUS NPETSEC_QcNvSetSpCode(const void *code);
NPETSEC_STATUS NPETSEC_QcNvGetSpCode(char *code);
NPETSEC_STATUS NPETSEC_QcNvGetSpCodeExternal(char *code);
/* code may be null: the provisioned SPC (default "000000") is used. */
NPETSEC_STATUS NPETSEC_QcNvSpcUnlock(const char *code);
NPETSEC_STATUS NPETSEC_WriteCdmaPrList(uint8_t nam, const void *data, uint32_t size);

//
// NVI update content.
//

/* *buffer and *buffer_size must be non-zero on entry, as in the original. */
NPETSEC_STATUS NPETSEC_GetNviUpdateContent(
    const char *variant, int32_t full, unsigned char **buffer, uint32_t *buffer_size);

//
// Modem partitions and EFS golden copy.
//

NPETSEC_STATUS NPETSEC_QcEraseModemPartition(int32_t erase_fsg, int32_t erase_modemst1,
                                             int32_t erase_modemst2, int32_t confirm);
NPETSEC_STATUS NPETSEC_InitializeQcGoldenCopy(void);

//
// Public secure data validation.
//

NPETSEC_STATUS NPETSEC_ValidatePublicSecureData(uint8_t *status, uint32_t *valid, const uint8_t *mask);

//
// NV updater service (RPC).
//

NPETSEC_STATUS NPETSEC_ExecuteNvUpdater(int32_t task);

#ifdef __cplusplus
}
#endif
#endif
