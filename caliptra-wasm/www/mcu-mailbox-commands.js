// Licensed under the Apache-2.0 license
//
// The commands the default MCU runtime takes on the MCU mailbox (MCI mailbox
// 0): their IDs and the layout of each request. Used by the emulator page
// (app.js) and by tests/mailbox-commands-test.mjs, which compares them with
// the request structs of each release's firmware.

import { COMMAND_INFO, fieldsFor, makeChecksummedRequest, packFields } from "./mailbox-commands.js";

const ASYM_ALGORITHM = [{value: 1, label: "ECC P-384"}, {value: 2, label: "ML-DSA-87"}];

const PKI_ENTITY_SLOT = [{value: 0, label: "Vendor"}, {value: 1, label: "Owner"}, {value: 2, label: "Tenant"}];

// The command menu's groups. The MCU passes a command with `core` on to
// Caliptra as that command, so the two requests have the same fields; with
// `wrapped`, the request holds the whole Caliptra request, with its checksum.
// `fields` are as in mailbox-commands.js.
export const MCU_COMMAND_GROUPS = {
  "Device": {
    MC_FIRMWARE_VERSION: { id: 0x4D465756, fields: [
      {name: "index", type: "enum", desc: "Firmware", options: [
        {value: 0, label: "Caliptra runtime"}, {value: 1, label: "MCU runtime"},
      ]},
    ] },
    MC_DEVICE_CAPABILITIES: { id: 0x4D434150 },
    MC_GET_LOG: { id: 0x4D474C47 },
    MC_CLEAR_LOG: { id: 0x4D434C47 },
    MC_FE_STATUS: { id: 0x4D434653 },
    MC_VENDOR_PK_HASH_STATUS: { id: 0x4D565053 },
    MC_FIPS_SELF_TEST_START: { id: 0x4D465354, core: "SELF_TEST_START" },
    MC_FIPS_SELF_TEST_GET_RESULTS: { id: 0x4D464752, core: "SELF_TEST_GET_RESULTS" },
  },
  "Certificates and attestation": {
    MC_GET_DPE_CERTIFICATE_CHAIN: { id: 0x4D444343, fields: [
      {name: "offset", type: "u32", desc: "Offset"},
      {name: "size", type: "u32", desc: "Size (at most 1024, or 4096 on 2.0)", default: 1024},
    ] },
    MC_GET_CERT_CHAIN_INFO: { id: 0x4D474349, fields: [
      {name: "pki_entity_slot", type: "enum", desc: "PKI entity", options: PKI_ENTITY_SLOT},
      {name: "algorithm", type: "enum", desc: "Algorithm", options: ASYM_ALGORITHM},
    ] },
    MC_GET_CERT_CHAIN: { id: 0x4D474343, fields: [
      {name: "pki_entity_slot", type: "enum", desc: "PKI entity", options: PKI_ENTITY_SLOT},
      {name: "algorithm", type: "enum", desc: "Algorithm", options: ASYM_ALGORITHM},
      {name: "offset", type: "u32", desc: "Offset"},
      {name: "length", type: "u32", desc: "Length (at most 4096)", default: 4096},
    ] },
    MC_SET_CERT_CHAIN: { id: 0x4D534343, fields: [
      {name: "pki_entity_slot", type: "enum", desc: "PKI entity", options: PKI_ENTITY_SLOT},
      {name: "algorithm", type: "enum", desc: "Algorithm", options: ASYM_ALGORITHM},
      {name: "device_key_id", type: "u32", desc: "Device key ID"},
      {name: "offset", type: "u32", desc: "Offset of this data in the chain"},
      {name: "total_size", type: "u32", desc: "Size of the whole chain"},
      {name: "data_len", type: "u32", desc: "Size of this data"},
      {name: "cert_data", type: "hex", size: 4096, desc: "Certificate data"},
    ] },
    MC_PROVISION_IDEV_CERT: { id: 0x4D504943, fields: [
      {name: "algorithm", type: "enum", desc: "Algorithm", options: ASYM_ALGORITHM},
      {name: "mode", type: "enum", desc: "Mode", options: [
        {value: 0, label: "Populate Caliptra only"}, {value: 1, label: "Also write and lock OTP"},
      ]},
      {name: "data_len", type: "u32", desc: "Size of the data"},
      {name: "data", type: "hex", size: 8192, desc: "IDevID certificate or signature"},
    ] },
    MC_GET_ATTESTATION: { id: 0x4D474154, fields: [
      {name: "evidence_format", type: "enum", desc: "Evidence format", options: [
        {value: 0, label: "Query the supported formats"}, {value: 1, label: "OCP EAT"}, {value: 2, label: "PCR quote"},
      ]},
      {name: "algorithm", type: "enum", desc: "Algorithm", options: ASYM_ALGORITHM},
      {name: "pki_entity_slot", type: "enum", desc: "PKI entity", options: PKI_ENTITY_SLOT},
      {name: "nonce", type: "hex", size: 32, desc: "Nonce"},
    ] },
  },
  "Signature verification": {
    MC_ECDSA384_SIG_VERIFY: { id: 0x4D454356, core: "ECDSA384_SIGNATURE_VERIFY" },
    MC_LMS_SIG_VERIFY: { id: 0x4D4C4D56, core: "LMS_SIGNATURE_VERIFY" },
  },
  "Cryptographic mailbox": {
    MC_CM_STATUS: { id: 0x4D435354, core: "CM_STATUS" },
    MC_IMPORT: { id: 0x4D43494D, core: "CM_IMPORT" },
    MC_DELETE: { id: 0x4D43444C, core: "CM_DELETE" },
    MC_SHA_INIT: { id: 0x4D435349, core: "CM_SHA_INIT" },
    MC_SHA_UPDATE: { id: 0x4D435355, core: "CM_SHA_UPDATE" },
    MC_SHA_FINAL: { id: 0x4D435346, core: "CM_SHA_FINAL" },
    MC_RANDOM_GENERATE: { id: 0x4D435247, core: "CM_RANDOM_GENERATE" },
    MC_RANDOM_STIR: { id: 0x4D435253, core: "CM_RANDOM_STIR" },
    MC_AES_ENCRYPT_INIT: { id: 0x4D434349, core: "CM_AES_ENCRYPT_INIT" },
    MC_AES_ENCRYPT_UPDATE: { id: 0x4D434355, core: "CM_AES_ENCRYPT_UPDATE" },
    MC_AES_DECRYPT_INIT: { id: 0x4D43414A, core: "CM_AES_DECRYPT_INIT" },
    MC_AES_DECRYPT_UPDATE: { id: 0x4D434155, core: "CM_AES_DECRYPT_UPDATE" },
    MC_AES_GCM_ENCRYPT_INIT: { id: 0x4D434749, core: "CM_AES_GCM_ENCRYPT_INIT" },
    MC_AES_GCM_ENCRYPT_UPDATE: { id: 0x4D434755, core: "CM_AES_GCM_ENCRYPT_UPDATE" },
    MC_AES_GCM_ENCRYPT_FINAL: { id: 0x4D434746, core: "CM_AES_GCM_ENCRYPT_FINAL" },
    MC_AES_GCM_DECRYPT_INIT: { id: 0x4D434449, core: "CM_AES_GCM_DECRYPT_INIT" },
    MC_AES_GCM_DECRYPT_UPDATE: { id: 0x4D434455, core: "CM_AES_GCM_DECRYPT_UPDATE" },
    MC_AES_GCM_DECRYPT_FINAL: { id: 0x4D434446, core: "CM_AES_GCM_DECRYPT_FINAL" },
    MC_ECDH_GENERATE: { id: 0x4D434547, core: "CM_ECDH_GENERATE" },
    MC_ECDH_FINISH: { id: 0x4D434546, core: "CM_ECDH_FINISH" },
    MC_HMAC: { id: 0x4D43484D, core: "CM_HMAC" },
    MC_HMAC_KDF_COUNTER: { id: 0x4D434B43, core: "CM_HMAC_KDF_COUNTER" },
    MC_HKDF_EXTRACT: { id: 0x4D434B54, core: "CM_HKDF_EXTRACT" },
    MC_HKDF_EXPAND: { id: 0x4D434B50, core: "CM_HKDF_EXPAND" },
    MC_ECDSA_CMK_PUBLIC_KEY: { id: 0x4D434550, core: "CM_ECDSA_PUBLIC_KEY" },
    MC_ECDSA_CMK_SIGN: { id: 0x4D434553, core: "CM_ECDSA_SIGN" },
    MC_ECDSA_CMK_VERIFY: { id: 0x4D434556, core: "CM_ECDSA_VERIFY" },
    MC_MLDSA_CMK_PUBLIC_KEY: { id: 0x4D4D4C50, core: "CM_MLDSA_PUBLIC_KEY" },
    MC_MLDSA_CMK_SIGN: { id: 0x4D4D4C53, core: "CM_MLDSA_SIGN" },
    MC_MLDSA_CMK_VERIFY: { id: 0x4D4D4C56, core: "CM_MLDSA_VERIFY" },
  },
  "Authorization and debug": {
    // Commands other than the challenge carry their own payload and an
    // authorization block, which only the raw input can express.
    MC_AUTHORIZED_COMMAND: { id: 0x00000012, fields: [
      {name: "command", type: "enum", desc: "Command (enter others as raw hex)", options: [
        {value: 0x4D414343, label: "MC_GET_AUTH_CMD_CHALLENGE"},
      ]},
    ] },
    MC_PROD_DEBUG_UNLOCK_REQ: { id: 0x4D505552, core: "PRODUCTION_AUTH_DEBUG_UNLOCK_REQ" },
    MC_PROD_DEBUG_UNLOCK_TOKEN: { id: 0x4D505554, core: "PRODUCTION_AUTH_DEBUG_UNLOCK_TOKEN", wrapped: true },
  },
};

export const MCU_COMMANDS = Object.assign({}, ...Object.values(MCU_COMMAND_GROUPS));

// The request fields of a command on a release ("2.1"); [] if it has none.
export function mcuFieldsFor(release, cmdKey) {
  const { core, fields } = MCU_COMMANDS[cmdKey];
  return core ? fieldsFor(release, core) : fields ?? [];
}

// Pack the payload (what follows the checksum) of a request. `values` is as for
// packFields.
export function packMcuPayload(release, cmdKey, values) {
  const { core, wrapped } = MCU_COMMANDS[cmdKey];
  const payload = packFields(mcuFieldsFor(release, cmdKey), values);
  return wrapped ? makeChecksummedRequest(COMMAND_INFO[core].id, payload) : payload;
}
