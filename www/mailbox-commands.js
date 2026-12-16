// Licensed under the Apache-2.0 license
//
// Caliptra's mailbox commands: their IDs, the layout of each request, and the
// code that packs a request. Used by the emulator page (app.js) and by
// tests/mailbox-commands-test.mjs, which compares the layouts here with the
// request structs of each release's firmware.

// Command IDs. 1.x numbers some commands differently; the page takes the ID
// from the loaded release's mailbox-commands.json. `hasInput` is false for
// commands that take no payload. `rawImage` commands take a bare firmware
// image, without the checksum other requests start with.
export const COMMAND_INFO = {
  // FIPS Commands
  VERSION:                { id: 0x46505652, hasInput: false },
  SELF_TEST_START:        { id: 0x46504C54, hasInput: false },
  SELF_TEST_GET_RESULTS:  { id: 0x46504C67, hasInput: false },
  SHUTDOWN:               { id: 0x46505344, hasInput: false },
  // Info / Status
  FW_INFO:                { id: 0x494E464F, hasInput: false },
  CAPABILITIES:           { id: 0x43415053, hasInput: false },
  GET_IMAGE_INFO:         { id: 0x494D4530, hasInput: true },
  GET_MCU_FW_SIZE:        { id: 0x474D4653, hasInput: false },
  // Certificate Commands (ECC384)
  GET_IDEV_ECC384_CERT:         { id: 0x49444543, hasInput: true },
  GET_IDEV_ECC384_INFO:         { id: 0x49444549, hasInput: false },
  POPULATE_IDEV_ECC384_CERT:    { id: 0x49444550, hasInput: true },
  GET_LDEV_ECC384_CERT:         { id: 0x4C444556, hasInput: true },
  GET_FMC_ALIAS_ECC384_CERT:    { id: 0x43455246, hasInput: true },
  GET_RT_ALIAS_ECC384_CERT:     { id: 0x43455252, hasInput: true },
  GET_IDEV_ECC384_CSR:          { id: 0x49444352, hasInput: true },
  GET_FMC_ALIAS_ECC384_CSR:     { id: 0x464D4352, hasInput: true },
  GET_ATTESTED_ECC384_CSR:      { id: 0x41454352, hasInput: true },
  // Certificate Commands (MLDSA87)
  GET_IDEV_MLDSA87_CERT:        { id: 0x49444D43, hasInput: true },
  GET_IDEV_MLDSA87_INFO:        { id: 0x49444D49, hasInput: false },
  POPULATE_IDEV_MLDSA87_CERT:   { id: 0x49444D50, hasInput: true },
  GET_LDEV_MLDSA87_CERT:        { id: 0x4C444D43, hasInput: true },
  GET_FMC_ALIAS_MLDSA87_CERT:   { id: 0x434D4346, hasInput: true },
  GET_RT_ALIAS_MLDSA87_CERT:    { id: 0x434D4352, hasInput: true },
  GET_IDEV_MLDSA87_CSR:         { id: 0x49444D52, hasInput: true },
  GET_FMC_ALIAS_MLDSA87_CSR:    { id: 0x464D4452, hasInput: true },
  GET_ATTESTED_MLDSA87_CSR:     { id: 0x414D4352, hasInput: true },
  // Signature Verification
  ECDSA384_SIGNATURE_VERIFY:    { id: 0x45435632, hasInput: true },
  LMS_SIGNATURE_VERIFY:         { id: 0x4C4D5632, hasInput: true },
  MLDSA87_SIGNATURE_VERIFY:     { id: 0x4D4C5632, hasInput: true },
  // 1.x only. Like 1.x's MLDSA87_SIGNATURE_VERIFY, these take the message
  // digest from the SHA accelerator.
  ECDSA384_VERIFY:              { id: 0x53494756, hasInput: true },
  LMS_VERIFY:                   { id: 0x4C4D5356, hasInput: true },
  // PQ.DevID (ML-DSA-87 identity), Caliptra 1.x runtime 1.3+
  SET_PQ_SEED:                  { id: 0x50515344, hasInput: true },
  GET_PQ_INFO:                  { id: 0x5051494E, hasInput: false },
  GET_PQ_CSR:                   { id: 0x50514353, hasInput: false },
  GET_ATTESTED_PQ_CSR:          { id: 0x41505143, hasInput: true },
  POPULATE_PQ_CERT:             { id: 0x50505143, hasInput: true },
  GET_PQ_CERT:                  { id: 0x47505143, hasInput: true },
  // Measurement / DPE
  STASH_MEASUREMENT:             { id: 0x4D454153, hasInput: true },
  INVOKE_DPE_ECC384:             { id: 0x44504543, hasInput: true },
  INVOKE_DPE_MLDSA87:            { id: 0x4450454D, hasInput: true },
  DPE_TAG_TCI:                   { id: 0x54514754, hasInput: true },
  DPE_GET_TAGGED_TCI:            { id: 0x47544744, hasInput: true },
  REALLOCATE_DPE_CONTEXT_LIMITS: { id: 0x52435458, hasInput: true },
  // PCR
  INCREMENT_PCR_RESET_COUNTER:   { id: 0x50435252, hasInput: true },
  QUOTE_PCRS_ECC384:             { id: 0x50435251, hasInput: true },
  QUOTE_PCRS_MLDSA87:            { id: 0x5043524D, hasInput: true },
  EXTEND_PCR:                    { id: 0x50435245, hasInput: true },
  GET_PCR_LOG:                   { id: 0x504C4F47, hasInput: false },
  // Attestation
  DISABLE_ATTESTATION:           { id: 0x4453424C, hasInput: false },
  ADD_SUBJECT_ALT_NAME:          { id: 0x414C544E, hasInput: true },
  CERTIFY_KEY_EXTENDED_ECC384:   { id: 0x434B4558, hasInput: true },
  CERTIFY_KEY_EXTENDED_MLDSA87:  { id: 0x434B584D, hasInput: true },
  CERTIFY_KEY_CHUNKS:            { id: 0x434B4348, hasInput: true },
  // Firmware
  ACTIVATE_FIRMWARE:             { id: 0x41435446, hasInput: true },
  FIRMWARE_LOAD:                 { id: 0x46574C44, hasInput: true, rawImage: true },
  FIRMWARE_VERIFY:               { id: 0x46575652, hasInput: true, rawImage: true },
  // Auth Manifest
  SET_AUTH_MANIFEST:             { id: 0x41544D4E, hasInput: true },
  VERIFY_AUTH_MANIFEST:          { id: 0x4154564D, hasInput: true },
  SET_OWNER_AUTH_MANIFEST:       { id: 0x4F414D4E, hasInput: true },
  VERIFY_OWNER_AUTH_MANIFEST:    { id: 0x4F41564D, hasInput: true },
  AUTHORIZE_AND_STASH:           { id: 0x41545348, hasInput: true },
  // Recovery
  RI_DOWNLOAD_FIRMWARE:          { id: 0x52494644, hasInput: true },
  RI_DOWNLOAD_ENCRYPTED_FIRMWARE:{ id: 0x52494645, hasInput: true },
  // Key Management
  SIGN_WITH_EXPORTED_ECDSA:      { id: 0x53574545, hasInput: true },
  SIGN_WITH_EXPORTED_MLDSA:      { id: 0x53574D4C, hasInput: true },
  REVOKE_EXPORTED_CDI_HANDLE:    { id: 0x52564348, hasInput: true },
  INSTALL_OWNER_PK_HASH:         { id: 0x4F574E50, hasInput: true },
  ZEROIZE_UDS_FE:                { id: 0x5A455546, hasInput: true },
  FE_PROG:                       { id: 0x46455052, hasInput: true },
  // Crypto Manager (CM) — individual commands (composite CM_SHA_HASH handled separately)
  CM_STATUS:                     { id: 0x434D5354, hasInput: false },
  CM_IMPORT:                     { id: 0x434D494D, hasInput: true },
  CM_KEY_GEN:                    { id: 0x434D4B47, hasInput: true },
  CM_DELETE:                     { id: 0x434D444C, hasInput: true },
  CM_CLEAR:                      { id: 0x434D434C, hasInput: false },
  CM_SHA:                        { id: 0x434D5348, hasInput: true },
  CM_SHA_INIT:                   { id: 0x434D5349, hasInput: true },
  CM_SHA_UPDATE:                 { id: 0x434D5355, hasInput: true },
  CM_SHA_FINAL:                  { id: 0x434D5346, hasInput: true },
  CM_SHA_DMA:                    { id: 0x434D5341, hasInput: true },
  CM_SHAKE256_INIT:              { id: 0x434D5849, hasInput: true },
  CM_SHAKE256_UPDATE:            { id: 0x434D5855, hasInput: true },
  CM_SHAKE256_FINAL:             { id: 0x434D5846, hasInput: true },
  CM_RANDOM_GENERATE:            { id: 0x434D5247, hasInput: true },
  CM_RANDOM_STIR:                { id: 0x434D5253, hasInput: true },
  CM_AES_ENCRYPT_INIT:           { id: 0x434D4149, hasInput: true },
  CM_AES_ENCRYPT_UPDATE:         { id: 0x434D4155, hasInput: true },
  CM_AES_DECRYPT_INIT:           { id: 0x434D414A, hasInput: true },
  CM_AES_DECRYPT_UPDATE:         { id: 0x434D4156, hasInput: true },
  CM_AES_GCM_ENCRYPT_INIT:       { id: 0x434D4749, hasInput: true },
  CM_AES_GCM_SPDM_ENCRYPT_INIT: { id: 0x434D5345, hasInput: true },
  CM_AES_GCM_ENCRYPT_UPDATE:     { id: 0x434D4755, hasInput: true },
  CM_AES_GCM_ENCRYPT_FINAL:      { id: 0x434D4746, hasInput: true },
  CM_AES_GCM_DECRYPT_INIT:       { id: 0x434D4449, hasInput: true },
  CM_AES_GCM_SPDM_DECRYPT_INIT: { id: 0x434D5344, hasInput: true },
  CM_AES_GCM_DECRYPT_UPDATE:     { id: 0x434D4455, hasInput: true },
  CM_AES_GCM_DECRYPT_FINAL:      { id: 0x434D4446, hasInput: true },
  CM_AES_GCM_DECRYPT_DMA:        { id: 0x434D4444, hasInput: true },
  CM_ECDH_GENERATE:              { id: 0x434D4547, hasInput: false },
  CM_ECDH_FINISH:                { id: 0x434D4546, hasInput: true },
  CM_HMAC:                       { id: 0x434D484D, hasInput: true },
  CM_HMAC_KDF_COUNTER:           { id: 0x434D4B43, hasInput: true },
  CM_HKDF_EXTRACT:               { id: 0x434D4B54, hasInput: true },
  CM_HKDF_EXPAND:                { id: 0x434D4B50, hasInput: true },
  CM_MLDSA_PUBLIC_KEY:           { id: 0x434D4D50, hasInput: true },
  CM_MLDSA_SIGN:                 { id: 0x434D4D53, hasInput: true },
  CM_MLDSA_VERIFY:               { id: 0x434D4D56, hasInput: true },
  CM_ECDSA_PUBLIC_KEY:           { id: 0x434D4550, hasInput: true },
  CM_ECDSA_SIGN:                 { id: 0x434D4553, hasInput: true },
  CM_ECDSA_VERIFY:               { id: 0x434D4556, hasInput: true },
  CM_DERIVE_STABLE_KEY:          { id: 0x494D4453, hasInput: true },
  CM_MLKEM_KEY_GEN:              { id: 0x434D4C4B, hasInput: true },
  CM_MLKEM_ENCAPSULATE:          { id: 0x434D4C45, hasInput: true },
  CM_MLKEM_DECAPSULATE:          { id: 0x434D4C44, hasInput: true },
  // Debug
  MANUF_DEBUG_UNLOCK_REQ_TOKEN:       { id: 0x4D445554, hasInput: true },
  PRODUCTION_AUTH_DEBUG_UNLOCK_REQ:    { id: 0x50445552, hasInput: true },
  PRODUCTION_AUTH_DEBUG_UNLOCK_TOKEN:  { id: 0x50445554, hasInput: true },
  EXTERNAL_MAILBOX_CMD:               { id: 0x4558544D, hasInput: true },
  // OCP Lock
  OCP_LOCK_REPORT_HEK_METADATA:      { id: 0x52484D54, hasInput: true },
  OCP_LOCK_GET_ALGORITHMS:            { id: 0x47414C47, hasInput: false },
  OCP_LOCK_INITIALIZE_MEK_SECRET:     { id: 0x494D4B53, hasInput: true },
  OCP_LOCK_MIX_MPK:                   { id: 0x4D4D504B, hasInput: true },
  OCP_LOCK_DERIVE_MEK:                { id: 0x444D454B, hasInput: true },
  OCP_LOCK_ENUMERATE_HPKE_HANDLES:    { id: 0x4548444C, hasInput: true },
  OCP_LOCK_ROTATE_HPKE_KEY:           { id: 0x5248504B, hasInput: true },
  OCP_LOCK_GENERATE_MEK:              { id: 0x474D454B, hasInput: true },
  OCP_LOCK_GET_HPKE_PUB_KEY:          { id: 0x4748504B, hasInput: true },
  OCP_LOCK_GENERATE_MPK:              { id: 0x474D504B, hasInput: true },
  OCP_LOCK_REWRAP_MPK:                { id: 0x52455750, hasInput: true },
  OCP_LOCK_ENABLE_MPK:                { id: 0x524D504B, hasInput: true },
  OCP_LOCK_TEST_ACCESS_KEY:           { id: 0x5441434B, hasInput: true },
  OCP_LOCK_CLEAR_KEY_CACHE:           { id: 0x434C4B43, hasInput: true },
  OCP_LOCK_GET_STATUS:                { id: 0x47535441, hasInput: false },
  OCP_LOCK_UNLOAD_MEK:                { id: 0x554D454B, hasInput: true },
  OCP_LOCK_LOAD_MEK:                  { id: 0x4C4D454B, hasInput: true },
  OCP_LOCK_LOAD_KAT_MEK:             { id: 0x4C4B4154, hasInput: true },
};

// The ID `cmdKey` has in `list`, a release's {name: id}, or undefined if the
// list lacks it. Matches by name, or else by the ID above.
export function resolveIn(list, cmdKey) {
  if (!list) return undefined;
  if (cmdKey in list) return list[cmdKey];
  const id = COMMAND_INFO[cmdKey]?.id;
  return Object.values(list).includes(id) ? id : undefined;
}

// The commands each release's ROM takes while it waits for firmware. Keyed by
// major version, or by release where those differ. It also takes
// MANUF_DEBUG_UNLOCK_REQ_TOKEN, earlier in the boot and only when the unlock
// was requested before it. On 1.x, GET_IDEV_ECC384_CSR needs ROM 1.2.
const ROM_1X = [
  "CAPABILITIES", "FIRMWARE_LOAD", "GET_IDEV_ECC384_CSR", "SELF_TEST_GET_RESULTS", "SELF_TEST_START",
  "SHUTDOWN", "STASH_MEASUREMENT", "VERSION",
];
const ROM_2X = [
  "CAPABILITIES", "CM_DERIVE_STABLE_KEY", "CM_HMAC", "CM_RANDOM_GENERATE", "CM_SHA",
  "ECDSA384_SIGNATURE_VERIFY", "FIRMWARE_LOAD", "GET_IDEV_ECC384_CSR", "GET_IDEV_MLDSA87_CSR",
  "GET_LDEV_ECC384_CERT", "GET_LDEV_MLDSA87_CERT", "MLDSA87_SIGNATURE_VERIFY", "RI_DOWNLOAD_FIRMWARE",
  "SELF_TEST_GET_RESULTS", "SELF_TEST_START", "SHUTDOWN", "VERSION",
];
const ROM_COMMANDS = {
  "1": ROM_1X,
  "2.0": [...ROM_2X, "INSTALL_OWNER_PK_HASH", "STASH_MEASUREMENT"],
  "2.1": [
    ...ROM_2X, "INSTALL_OWNER_PK_HASH", "OCP_LOCK_REPORT_HEK_METADATA", "RI_DOWNLOAD_ENCRYPTED_FIRMWARE",
    "STASH_MEASUREMENT", "ZEROIZE_UDS_FE",
  ],
  "2": [...ROM_2X, "OCP_LOCK_REPORT_HEK_METADATA", "RI_DOWNLOAD_ENCRYPTED_FIRMWARE", "ZEROIZE_UDS_FE"],
};

export function romCommands(release) {
  return ROM_COMMANDS[release] ?? ROM_COMMANDS[release.split(".")[0]] ?? [];
}

// Commands that only the ROM takes; the runtime does not implement them.
export const ROM_ONLY_COMMANDS = new Set([
  "CM_SHA", "INSTALL_OWNER_PK_HASH", "MANUF_DEBUG_UNLOCK_REQ_TOKEN", "OCP_LOCK_REPORT_HEK_METADATA",
  "RI_DOWNLOAD_ENCRYPTED_FIRMWARE", "RI_DOWNLOAD_FIRMWARE",
]);

// Request fields, in the order they are sent after the checksum:
//   u8, u16, u32  a little-endian integer
//   enum          a u32 with a fixed set of values; `since` is the first
//                 release that has the value
//   hex           `size` bytes, zero-padded
//   pad           `size` zero bytes, not shown in the form
//   sha-acc       a message that is not part of the request: it is hashed in
//                 the SHA accelerator before the command is sent

const HASH_ALGORITHM = [{value: 1, label: "SHA-384"}, {value: 2, label: "SHA-512"}];

const KEY_USAGE = [
  {value: 1, label: "HMAC"},
  {value: 2, label: "AES"},
  {value: 3, label: "ECDSA"},
  {value: 4, label: "ML-DSA"},
  {value: 5, label: "ML-KEM", since: "2.1"},
];

// AxiResponseInfo
const AXI_RESPONSE = [
  {name: "axi_response.addr_lo", type: "u32", desc: "AXI response address (low)"},
  {name: "axi_response.addr_hi", type: "u32", desc: "AXI response address (high)"},
  {name: "axi_response.max_size", type: "u32", desc: "AXI response buffer size"},
];

// WrappedKey, entered as the bytes an earlier command returned.
const WRAPPED_KEY_SIZE = 148;

// SealedAccessKey
const SEALED_ACCESS_KEY = [
  {name: "sealed_access_key.hpke_handle.handle", type: "u32", desc: "HPKE handle"},
  {name: "sealed_access_key.hpke_handle.hpke_algorithm", type: "enum", desc: "HPKE algorithm", options: [
    {value: 1, label: "ECDH P-384"},
    {value: 2, label: "ML-KEM-1024"},
    {value: 4, label: "ML-KEM-1024 and ECDH P-384"},
  ]},
  {name: "sealed_access_key.access_key_len", type: "u32", desc: "Access key size", default: 32},
  {name: "sealed_access_key.info_len", type: "u32", desc: "HPKE info size"},
  {name: "sealed_access_key.info", type: "hex", size: 256, desc: "HPKE info"},
  {name: "sealed_access_key.kem_ciphertext", type: "hex", size: 1665, desc: "KEM ciphertext"},
  {name: "sealed_access_key._padding", type: "pad", size: 3},
  {name: "sealed_access_key.ak_ciphertext", type: "hex", size: 48, desc: "Access key ciphertext and tag"},
];

const COMMAND_FIELDS = {
  SET_PQ_SEED: [
    {name: "seed", type: "hex", size: 32, desc: "PQ.DevID seed (32 bytes)", default: "5a".repeat(32)},
  ],
  GET_PQ_INFO: [],
  GET_PQ_CSR: [],
  GET_ATTESTED_PQ_CSR: [
    {name: "key_id", type: "u32", desc: "Key ID (1 = PQ.DevID, 0 = key inventory)", default: 1},
    {name: "nonce", type: "hex", size: 32, desc: "Nonce (32 bytes)"},
  ],
  POPULATE_PQ_CERT: [
    {name: "cert_size", type: "u32", desc: "Certificate size"},
    {name: "cert", type: "hex", size: 8192, desc: "DER-encoded PQ.DevID certificate"},
  ],
  GET_PQ_CERT: [
    {name: "tbs_size", type: "u32", desc: "TBS size"},
    {name: "signature", type: "hex", size: 4627, desc: "ML-DSA-87 signature over the TBS"},
    {name: "tbs", type: "hex", size: 3543, desc: "TBS certificate data"},
    {name: "_pad", type: "pad", size: 2},
  ],
  // Header-only commands
  VERSION: [],
  SELF_TEST_START: [],
  SELF_TEST_GET_RESULTS: [],
  SHUTDOWN: [],
  FW_INFO: [],
  CAPABILITIES: [],
  GET_MCU_FW_SIZE: [],
  GET_IDEV_ECC384_INFO: [],
  GET_IDEV_MLDSA87_INFO: [],
  GET_PCR_LOG: [],
  DISABLE_ATTESTATION: [],
  CM_STATUS: [],
  CM_CLEAR: [],
  CM_ECDH_GENERATE: [],
  RI_DOWNLOAD_FIRMWARE: [],
  RI_DOWNLOAD_ENCRYPTED_FIRMWARE: [],
  OCP_LOCK_GET_ALGORITHMS: [],
  OCP_LOCK_GET_STATUS: [],
  GET_LDEV_ECC384_CERT: [],
  GET_FMC_ALIAS_ECC384_CERT: [],
  GET_RT_ALIAS_ECC384_CERT: [],
  GET_IDEV_ECC384_CSR: [],
  GET_FMC_ALIAS_ECC384_CSR: [],
  GET_LDEV_MLDSA87_CERT: [],
  GET_FMC_ALIAS_MLDSA87_CERT: [],
  GET_RT_ALIAS_MLDSA87_CERT: [],
  GET_IDEV_MLDSA87_CSR: [],
  GET_FMC_ALIAS_MLDSA87_CSR: [],

  // --- Commands with fields ---

  ACTIVATE_FIRMWARE: [
    {name: "fw_id_count", type: "u32", desc: "Number of FW IDs"},
    {name: "fw_ids", type: "hex", size: 512, desc: "FW ID array (u32[128])"},
    {name: "mcu_fw_image_size", type: "u32", desc: "MCU FW image size"},
    {name: "flags", type: "u32", desc: "Flags (1 = initial activate; bits 1-2: manifest, 0 = vendor and owner, 1 = owner)"},
  ],

  GET_IDEV_ECC384_CERT: [
    {name: "tbs_size", type: "u32", desc: "TBS data size"},
    {name: "signature_r", type: "hex", size: 48, desc: "ECDSA signature R"},
    {name: "signature_s", type: "hex", size: 48, desc: "ECDSA signature S"},
    {name: "tbs", type: "hex", size: 916, desc: "TBS certificate data"},
  ],

  GET_IDEV_MLDSA87_CERT: [
    {name: "tbs_size", type: "u32", desc: "TBS data size"},
    {name: "signature", type: "hex", size: 4628, desc: "MLDSA87 signature"},
    {name: "tbs", type: "hex", size: 2820, desc: "TBS certificate data"},
  ],

  POPULATE_IDEV_ECC384_CERT: [
    {name: "cert_size", type: "u32", desc: "Certificate size"},
    {name: "cert", type: "hex", size: 1024, desc: "Certificate data"},
  ],

  POPULATE_IDEV_MLDSA87_CERT: [
    {name: "cert_size", type: "u32", desc: "Certificate size"},
    {name: "cert", type: "hex", size: 8192, desc: "Certificate data"},
  ],

  GET_ATTESTED_ECC384_CSR: [
    {name: "key_id", type: "u32", desc: "Key ID"},
    {name: "nonce", type: "hex", size: 32, desc: "Nonce (32 bytes)"},
  ],

  GET_ATTESTED_MLDSA87_CSR: [
    {name: "key_id", type: "u32", desc: "Key ID"},
    {name: "nonce", type: "hex", size: 32, desc: "Nonce (32 bytes)"},
  ],

  ECDSA384_SIGNATURE_VERIFY: [
    {name: "pub_key_x", type: "hex", size: 48, desc: "Public key X"},
    {name: "pub_key_y", type: "hex", size: 48, desc: "Public key Y"},
    {name: "signature_r", type: "hex", size: 48, desc: "Signature R"},
    {name: "signature_s", type: "hex", size: 48, desc: "Signature S"},
    {name: "hash", type: "hex", size: 48, desc: "SHA-384 hash to verify"},
  ],

  LMS_SIGNATURE_VERIFY: [
    {name: "pub_key_tree_type", type: "u32", desc: "Tree type"},
    {name: "pub_key_ots_type", type: "u32", desc: "OTS type"},
    {name: "pub_key_id", type: "hex", size: 16, desc: "Public key ID"},
    {name: "pub_key_digest", type: "hex", size: 24, desc: "Public key digest"},
    {name: "signature_q", type: "u32", desc: "Signature Q"},
    {name: "signature_ots", type: "hex", size: 1252, desc: "OTS signature"},
    {name: "signature_tree_type", type: "u32", desc: "Signature tree type"},
    {name: "signature_tree_path", type: "hex", size: 360, desc: "Tree path"},
    {name: "hash", type: "hex", size: 48, desc: "Hash to verify"},
  ],

  MLDSA87_SIGNATURE_VERIFY: [
    {name: "pub_key", type: "hex", size: 2592, desc: "MLDSA87 public key"},
    {name: "signature", type: "hex", size: 4628, desc: "MLDSA87 signature"},
    {name: "message_size", type: "u32", desc: "Message size"},
    {name: "message", type: "hex", size: 4096, desc: "Message"},
  ],

  STASH_MEASUREMENT: [
    {name: "metadata", type: "hex", size: 4, desc: "Metadata"},
    {name: "measurement", type: "hex", size: 48, desc: "Measurement (SHA-384)"},
    {name: "context", type: "hex", size: 48, desc: "Context (SHA-384)"},
    {name: "svn", type: "u32", desc: "Security Version Number"},
  ],

  INVOKE_DPE_ECC384: [
    {name: "data_size", type: "u32", desc: "DPE command data size"},
    {name: "data", type: "hex", size: 512, desc: "DPE command data"},
  ],

  INVOKE_DPE_MLDSA87: [
    {name: "flags", type: "u32", desc: "Flags (0x80000000 = write the response to the AXI address)"},
    ...AXI_RESPONSE,
    {name: "data_size", type: "u32", desc: "DPE command data size"},
    {name: "data", type: "hex", size: 1108, desc: "DPE command data"},
  ],

  EXTEND_PCR: [
    {name: "pcr_idx", type: "u32", desc: "PCR index"},
    {name: "data", type: "hex", size: 48, desc: "Data to extend (SHA-384)"},
  ],

  ADD_SUBJECT_ALT_NAME: [
    {name: "dmtf_device_info_size", type: "u32", desc: "Device info size"},
    {name: "dmtf_device_info", type: "hex", size: 128, desc: "DMTF device info"},
  ],

  DPE_TAG_TCI: [
    {name: "handle", type: "hex", size: 16, desc: "DPE context handle"},
    {name: "tag", type: "u32", desc: "Tag value"},
  ],

  DPE_GET_TAGGED_TCI: [
    {name: "tag", type: "u32", desc: "Tag to look up"},
  ],

  INCREMENT_PCR_RESET_COUNTER: [
    {name: "index", type: "u32", desc: "PCR index"},
  ],

  QUOTE_PCRS_ECC384: [
    {name: "nonce", type: "hex", size: 32, desc: "Nonce (32 bytes)"},
  ],

  QUOTE_PCRS_MLDSA87: [
    {name: "nonce", type: "hex", size: 32, desc: "Nonce (32 bytes)"},
  ],

  AUTHORIZE_AND_STASH: [
    {name: "fw_id", type: "hex", size: 4, desc: "Firmware ID"},
    {name: "measurement", type: "hex", size: 48, desc: "Image digest (SHA-384)"},
    {name: "context", type: "hex", size: 48, desc: "Context (SHA-384)"},
    {name: "svn", type: "u32", desc: "Security Version Number"},
    {name: "flags", type: "u32", desc: "Flags (1 = skip stash; bits 1-2: manifest, 0 = vendor and owner, 1 = owner)"},
    {name: "source", type: "enum", desc: "Image source", options: [{value: 1, label: "Digest in this request"}, {value: 2, label: "Load address"}, {value: 3, label: "Staging address"}]},
    {name: "image_size", type: "u32", desc: "Image size in bytes"},
  ],

  GET_IMAGE_INFO: [
    {name: "fw_id", type: "hex", size: 4, desc: "Firmware ID"},
    {name: "flags", type: "u32", desc: "Flags (bits 1-2: manifest, 0 = vendor and owner, 1 = owner)"},
  ],

  INSTALL_OWNER_PK_HASH: [
    {name: "digest", type: "hex", size: 48, desc: "Owner PK hash (u32[12])"},
  ],

  REALLOCATE_DPE_CONTEXT_LIMITS: [
    {name: "pl0_context_limit", type: "u32", desc: "PL0 context limit"},
  ],

  ZEROIZE_UDS_FE: [
    {name: "flags", type: "u32", desc: "Flags"},
  ],

  FE_PROG: [
    {name: "partition", type: "u32", desc: "Partition"},
  ],

  MANUF_DEBUG_UNLOCK_REQ_TOKEN: [
    // The token caliptra-sw's emulator sets the fuse from.
    {name: "token", type: "hex", size: 32, desc: "Unlock token (the default matches the emulator's fuse)",
      default: "d8922c55792b737f2913f3e5cbe654756252016eaee963a1dd4e753af787f096"},
  ],

  EXTERNAL_MAILBOX_CMD: [
    {name: "command_id", type: "u32", desc: "Command ID"},
    {name: "command_size", type: "u32", desc: "Command size"},
    {name: "axi_address_start_low", type: "u32", desc: "AXI address (low)"},
    {name: "axi_address_start_high", type: "u32", desc: "AXI address (high)"},
  ],

  CERTIFY_KEY_EXTENDED_ECC384: [
    {name: "flags", type: "u32", desc: "CertifyKeyExtendedFlags"},
    {name: "certify_key_req", type: "hex", size: 72, desc: "Inner CertifyKey request data"},
  ],

  CERTIFY_KEY_EXTENDED_MLDSA87: [
    {name: "flags", type: "u32", desc: "Flags (0x40000000 = write the response to the AXI address)"},
    ...AXI_RESPONSE,
    {name: "certify_key_req", type: "hex", size: 72, desc: "Inner CertifyKey request data"},
  ],

  CERTIFY_KEY_CHUNKS: [
    {name: "flags", type: "enum", desc: "Profile", options: [{value: 0, label: "ECC P-384"}, {value: 0x80000000, label: "ML-DSA-87"}]},
    {name: "reserved", type: "u32", desc: "Reserved (0)"},
    {name: "max_size", type: "u32", desc: "Largest chunk to return (0 = 15360)"},
    {name: "offset", type: "u32", desc: "Offset into the CertifyKey response"},
    {name: "certify_key_req", type: "hex", size: 72, desc: "Inner CertifyKey request data"},
  ],

  PRODUCTION_AUTH_DEBUG_UNLOCK_REQ: [
    {name: "length", type: "u32", desc: "Length (in DWORDs)", default: 2},
    {name: "unlock_level", type: "u8", desc: "Debug unlock level (1-8)", default: 1},
    {name: "reserved", type: "pad", size: 3},
  ],

  PRODUCTION_AUTH_DEBUG_UNLOCK_TOKEN: [
    {name: "length", type: "u32", desc: "Length (in DWORDs)", default: 1875},
    {name: "unique_device_identifier", type: "hex", size: 32, desc: "Unique device identifier, from the challenge"},
    {name: "unlock_level", type: "u8", desc: "Debug unlock level (1-8)", default: 1},
    {name: "reserved", type: "pad", size: 3},
    {name: "challenge", type: "hex", size: 48, desc: "Challenge"},
    {name: "ecc_public_key", type: "hex", size: 96, desc: "ECC public key (u32[24])"},
    {name: "mldsa_public_key", type: "hex", size: 2592, desc: "MLDSA87 public key (u32[648])"},
    {name: "ecc_signature", type: "hex", size: 96, desc: "ECC signature, R then S (u32[24])"},
    {name: "mldsa_signature", type: "hex", size: 4628, desc: "MLDSA87 signature (u32[1157])"},
  ],

  SET_AUTH_MANIFEST: [
    {name: "manifest_size", type: "u32", desc: "Manifest size"},
    {name: "manifest", type: "hex", size: 34816, desc: "Auth manifest data"},
  ],

  VERIFY_AUTH_MANIFEST: [
    {name: "manifest_size", type: "u32", desc: "Manifest size"},
    {name: "manifest", type: "hex", size: 34816, desc: "Auth manifest data"},
  ],

  SET_OWNER_AUTH_MANIFEST: [
    {name: "manifest_size", type: "u32", desc: "Manifest size"},
    {name: "manifest", type: "hex", size: 24576, desc: "Owner auth manifest data"},
  ],

  VERIFY_OWNER_AUTH_MANIFEST: [
    {name: "manifest_size", type: "u32", desc: "Manifest size"},
    {name: "manifest", type: "hex", size: 24576, desc: "Owner auth manifest data"},
  ],

  SIGN_WITH_EXPORTED_ECDSA: [
    {name: "exported_cdi_handle", type: "hex", size: 32, desc: "Exported CDI handle"},
    {name: "tbs", type: "hex", size: 48, desc: "TBS digest"},
  ],

  SIGN_WITH_EXPORTED_MLDSA: [
    {name: "exported_cdi_handle", type: "hex", size: 32, desc: "Exported CDI handle"},
    {name: "sign_type", type: "enum", desc: "Input type", options: [{value: 1, label: "Message"}, {value: 0, label: "Mu (64-byte pre-hash)"}]},
    {name: "tbs_size", type: "u32", desc: "TBS size"},
    {name: "tbs", type: "hex", size: 1024, desc: "Data to sign"},
  ],

  REVOKE_EXPORTED_CDI_HANDLE: [
    {name: "exported_cdi_handle", type: "hex", size: 32, desc: "Exported CDI handle"},
  ],

  // --- Crypto Manager (CM) commands ---

  CM_IMPORT: [
    {name: "key_usage", type: "enum", desc: "Key usage", options: KEY_USAGE},
    {name: "input_size", type: "u32", desc: "Key size"},
    {name: "input", type: "hex", size: 64, desc: "Key data"},
  ],

  CM_KEY_GEN: [
    {name: "key_usage", type: "enum", desc: "Key usage", options: KEY_USAGE},
    {name: "key_size", type: "u32", desc: "Key size in bytes (HMAC 48 or 64, AES 32, ECDSA 48, ML-DSA 32, ML-KEM 64)", default: 48},
  ],

  CM_DELETE: [
    {name: "cmk", type: "hex", size: 128, desc: "CM Key handle"},
  ],

  CM_SHA_INIT: [
    {name: "hash_algorithm", type: "enum", desc: "Hash algorithm", options: HASH_ALGORITHM},
    {name: "input_size", type: "u32", desc: "Input data size"},
    {name: "input", type: "hex", size: 4096, desc: "Input data"},
  ],

  CM_SHA_UPDATE: [
    {name: "context", type: "hex", size: 200, desc: "SHA context (from INIT/previous UPDATE)"},
    {name: "input_size", type: "u32", desc: "Input data size"},
    {name: "input", type: "hex", size: 4096, desc: "Input data"},
  ],

  CM_SHA_FINAL: [
    {name: "context", type: "hex", size: 200, desc: "SHA context"},
    {name: "input_size", type: "u32", desc: "Input data size"},
    {name: "input", type: "hex", size: 4096, desc: "Input data"},
  ],

  CM_SHA: [
    {name: "hash_algorithm", type: "enum", desc: "Hash algorithm", options: HASH_ALGORITHM},
    {name: "input_size", type: "u32", desc: "Input data size"},
    {name: "input", type: "hex", size: 16372, desc: "Input data"},
  ],

  CM_SHA_DMA: [
    {name: "flags", type: "u32", desc: "Flags (0)"},
    {name: "hash_algorithm", type: "enum", desc: "Hash algorithm", options: HASH_ALGORITHM},
    {name: "axi_addr_lo", type: "u32", desc: "AXI address (low)"},
    {name: "axi_addr_hi", type: "u32", desc: "AXI address (high)"},
    {name: "length", type: "u32", desc: "Data length (a multiple of 4)"},
  ],

  CM_SHAKE256_INIT: [
    {name: "input_size", type: "u32", desc: "Input data size"},
    {name: "input", type: "hex", size: 4096, desc: "Input data"},
  ],

  CM_SHAKE256_UPDATE: [
    {name: "context", type: "hex", size: 44, desc: "SHAKE256 context"},
    {name: "input_size", type: "u32", desc: "Input data size"},
    {name: "input", type: "hex", size: 4096, desc: "Input data"},
  ],

  CM_SHAKE256_FINAL: [
    {name: "context", type: "hex", size: 44, desc: "SHAKE256 context"},
    {name: "input_size", type: "u32", desc: "Input data size"},
    {name: "input", type: "hex", size: 4096, desc: "Input data"},
  ],

  CM_RANDOM_GENERATE: [
    {name: "size", type: "u32", desc: "Number of random bytes to generate"},
  ],

  CM_RANDOM_STIR: [
    {name: "input_size", type: "u32", desc: "Entropy data size"},
    {name: "input", type: "hex", size: 4096, desc: "Entropy data"},
  ],

  CM_AES_ENCRYPT_INIT: [
    {name: "cmk", type: "hex", size: 128, desc: "CM Key handle"},
    {name: "mode", type: "enum", desc: "AES mode", options: [{value: 1, label: "CBC"}, {value: 2, label: "CTR"}]},
    {name: "plaintext_size", type: "u32", desc: "Plaintext size"},
    {name: "plaintext", type: "hex", size: 4096, desc: "Plaintext data"},
  ],

  CM_AES_ENCRYPT_UPDATE: [
    {name: "context", type: "hex", size: 156, desc: "AES context"},
    {name: "plaintext_size", type: "u32", desc: "Plaintext size"},
    {name: "plaintext", type: "hex", size: 4096, desc: "Plaintext data"},
  ],

  CM_AES_DECRYPT_INIT: [
    {name: "cmk", type: "hex", size: 128, desc: "CM Key handle"},
    {name: "mode", type: "enum", desc: "AES mode", options: [{value: 1, label: "CBC"}, {value: 2, label: "CTR"}]},
    {name: "iv", type: "hex", size: 16, desc: "Initialization vector"},
    {name: "ciphertext_size", type: "u32", desc: "Ciphertext size"},
    {name: "ciphertext", type: "hex", size: 4096, desc: "Ciphertext data"},
  ],

  CM_AES_DECRYPT_UPDATE: [
    {name: "context", type: "hex", size: 156, desc: "AES context"},
    {name: "ciphertext_size", type: "u32", desc: "Ciphertext size"},
    {name: "ciphertext", type: "hex", size: 4096, desc: "Ciphertext data"},
  ],

  CM_AES_GCM_ENCRYPT_INIT: [
    {name: "flags", type: "u32", desc: "Flags"},
    {name: "cmk", type: "hex", size: 128, desc: "CM Key handle"},
    {name: "aad_size", type: "u32", desc: "AAD size"},
    {name: "aad", type: "hex", size: 4096, desc: "Additional authenticated data"},
  ],

  CM_AES_GCM_SPDM_ENCRYPT_INIT: [
    {name: "spdm_flags", type: "u32", desc: "SPDM flags"},
    {name: "spdm_counter", type: "hex", size: 8, desc: "SPDM counter"},
    {name: "cmk", type: "hex", size: 128, desc: "CM Key handle"},
    {name: "aad_size", type: "u32", desc: "AAD size"},
    {name: "aad", type: "hex", size: 4096, desc: "Additional authenticated data"},
  ],

  CM_AES_GCM_ENCRYPT_UPDATE: [
    {name: "context", type: "hex", size: 128, desc: "AES-GCM context"},
    {name: "plaintext_size", type: "u32", desc: "Plaintext size"},
    {name: "plaintext", type: "hex", size: 4096, desc: "Plaintext data"},
  ],

  CM_AES_GCM_ENCRYPT_FINAL: [
    {name: "context", type: "hex", size: 128, desc: "AES-GCM context"},
    {name: "plaintext_size", type: "u32", desc: "Plaintext size"},
    {name: "plaintext", type: "hex", size: 4096, desc: "Plaintext data"},
  ],

  CM_AES_GCM_DECRYPT_INIT: [
    {name: "flags", type: "u32", desc: "Flags"},
    {name: "cmk", type: "hex", size: 128, desc: "CM Key handle"},
    {name: "iv", type: "hex", size: 12, desc: "IV (u32[3])"},
    {name: "aad_size", type: "u32", desc: "AAD size"},
    {name: "aad", type: "hex", size: 4096, desc: "Additional authenticated data"},
  ],

  CM_AES_GCM_SPDM_DECRYPT_INIT: [
    {name: "spdm_flags", type: "u32", desc: "SPDM flags"},
    {name: "spdm_counter", type: "hex", size: 8, desc: "SPDM counter"},
    {name: "cmk", type: "hex", size: 128, desc: "CM Key handle"},
    {name: "aad_size", type: "u32", desc: "AAD size"},
    {name: "aad", type: "hex", size: 4096, desc: "Additional authenticated data"},
  ],

  CM_AES_GCM_DECRYPT_UPDATE: [
    {name: "context", type: "hex", size: 128, desc: "AES-GCM context"},
    {name: "ciphertext_size", type: "u32", desc: "Ciphertext size"},
    {name: "ciphertext", type: "hex", size: 4096, desc: "Ciphertext data"},
  ],

  CM_AES_GCM_DECRYPT_FINAL: [
    {name: "context", type: "hex", size: 128, desc: "AES-GCM context"},
    {name: "tag_len", type: "u32", desc: "Tag length"},
    {name: "tag", type: "hex", size: 16, desc: "GCM tag (u32[4])"},
    {name: "ciphertext_size", type: "u32", desc: "Ciphertext size"},
    {name: "ciphertext", type: "hex", size: 4096, desc: "Ciphertext data"},
  ],

  CM_AES_GCM_DECRYPT_DMA: [
    {name: "cmk", type: "hex", size: 128, desc: "CM Key handle"},
    {name: "iv", type: "hex", size: 12, desc: "IV (u32[3])"},
    {name: "tag", type: "hex", size: 16, desc: "GCM tag (u32[4])"},
    {name: "encrypted_data_sha384", type: "hex", size: 48, desc: "SHA-384 of encrypted data"},
    {name: "axi_addr_lo", type: "u32", desc: "AXI address (low)"},
    {name: "axi_addr_hi", type: "u32", desc: "AXI address (high)"},
    {name: "length", type: "u32", desc: "Data length"},
    {name: "aad_length", type: "u32", desc: "AAD length"},
    {name: "aad", type: "hex", size: 4096, desc: "Additional authenticated data"},
  ],

  CM_ECDH_FINISH: [
    {name: "context", type: "hex", size: 76, desc: "ECDH context"},
    {name: "key_usage", type: "enum", desc: "Output key usage", options: KEY_USAGE},
    {name: "incoming_exchange_data", type: "hex", size: 96, desc: "Incoming ECDH exchange data"},
  ],

  CM_HMAC: [
    {name: "cmk", type: "hex", size: 128, desc: "CM Key handle"},
    {name: "hash_algorithm", type: "enum", desc: "Hash algorithm", options: HASH_ALGORITHM},
    {name: "data_size", type: "u32", desc: "Data size"},
    {name: "data", type: "hex", size: 4096, desc: "Data to HMAC"},
  ],

  CM_HMAC_KDF_COUNTER: [
    {name: "kin", type: "hex", size: 128, desc: "Input key (CM Key handle)"},
    {name: "hash_algorithm", type: "enum", desc: "Hash algorithm", options: HASH_ALGORITHM},
    {name: "key_usage", type: "enum", desc: "Output key usage", options: KEY_USAGE},
    {name: "key_size", type: "u32", desc: "Output key size"},
    {name: "label_size", type: "u32", desc: "Label size"},
    {name: "label", type: "hex", size: 4096, desc: "KDF label"},
  ],

  CM_HKDF_EXTRACT: [
    {name: "hash_algorithm", type: "enum", desc: "Hash algorithm", options: HASH_ALGORITHM},
    {name: "salt", type: "hex", size: 128, desc: "Salt (CM Key handle)"},
    {name: "ikm", type: "hex", size: 128, desc: "Input keying material (CM Key handle)"},
  ],

  CM_HKDF_EXPAND: [
    {name: "prk", type: "hex", size: 128, desc: "PRK (CM Key handle)"},
    {name: "hash_algorithm", type: "enum", desc: "Hash algorithm", options: HASH_ALGORITHM},
    {name: "key_usage", type: "enum", desc: "Output key usage", options: KEY_USAGE},
    {name: "key_size", type: "u32", desc: "Output key size"},
    {name: "info_size", type: "u32", desc: "Info size"},
    {name: "info", type: "hex", size: 4096, desc: "HKDF info"},
  ],

  CM_MLDSA_PUBLIC_KEY: [
    {name: "cmk", type: "hex", size: 128, desc: "CM Key handle"},
  ],

  CM_MLDSA_SIGN: [
    {name: "cmk", type: "hex", size: 128, desc: "CM Key handle"},
    {name: "message_size", type: "u32", desc: "Message size"},
    {name: "message", type: "hex", size: 4096, desc: "Message to sign"},
  ],

  CM_MLDSA_VERIFY: [
    {name: "cmk", type: "hex", size: 128, desc: "CM Key handle (public key)"},
    {name: "signature", type: "hex", size: 4628, desc: "MLDSA87 signature"},
    {name: "message_size", type: "u32", desc: "Message size"},
    {name: "message", type: "hex", size: 4096, desc: "Message"},
  ],

  CM_ECDSA_PUBLIC_KEY: [
    {name: "cmk", type: "hex", size: 128, desc: "CM Key handle"},
  ],

  CM_ECDSA_SIGN: [
    {name: "cmk", type: "hex", size: 128, desc: "CM Key handle"},
    {name: "message_size", type: "u32", desc: "Message size"},
    {name: "message", type: "hex", size: 4096, desc: "Message to sign"},
  ],

  CM_ECDSA_VERIFY: [
    {name: "cmk", type: "hex", size: 128, desc: "CM Key handle (public key)"},
    {name: "signature_r", type: "hex", size: 48, desc: "Signature R"},
    {name: "signature_s", type: "hex", size: 48, desc: "Signature S"},
    {name: "message_size", type: "u32", desc: "Message size"},
    {name: "message", type: "hex", size: 4096, desc: "Message"},
  ],

  CM_DERIVE_STABLE_KEY: [
    {name: "key_type", type: "enum", desc: "Key type", options: [{value: 1, label: "IDevID"}, {value: 2, label: "LDevID"}, {value: 3, label: "Stable Owner Key", since: "2.1"}]},
    {name: "info", type: "hex", size: 32, desc: "Derivation info"},
  ],

  CM_MLKEM_KEY_GEN: [
    {name: "cmk", type: "hex", size: 128, desc: "CM Key handle (seed)"},
  ],

  CM_MLKEM_ENCAPSULATE: [
    {name: "key_usage", type: "enum", desc: "Output key usage", options: KEY_USAGE},
    {name: "encaps_key", type: "hex", size: 1568, desc: "Encapsulation key"},
  ],

  CM_MLKEM_DECAPSULATE: [
    {name: "key_usage", type: "enum", desc: "Output key usage", options: KEY_USAGE},
    {name: "cmk", type: "hex", size: 128, desc: "CM Key handle"},
    {name: "ciphertext", type: "hex", size: 1568, desc: "Ciphertext"},
  ],

  // --- OCP Lock commands ---

  OCP_LOCK_REPORT_HEK_METADATA: [
    {name: "reserved0", type: "u32", desc: "Reserved (0)"},
    {name: "total_slots", type: "u16", desc: "Total slots"},
    {name: "active_slots", type: "u16", desc: "Active slots"},
    {name: "seed_state", type: "u16", desc: "Seed state (4 = programmed, empty, as the emulator's seed fuses are; 1 = programmed)", default: 4},
    {name: "padding0", type: "pad", size: 2},
  ],

  OCP_LOCK_ENUMERATE_HPKE_HANDLES: [
    {name: "reserved", type: "u32", desc: "Reserved (0)"},
  ],

  OCP_LOCK_ROTATE_HPKE_KEY: [
    {name: "reserved", type: "u32", desc: "Reserved (0)"},
    {name: "hpke_handle", type: "u32", desc: "HPKE handle"},
  ],

  OCP_LOCK_GENERATE_MEK: [
    {name: "reserved", type: "u32", desc: "Reserved (0)"},
  ],

  OCP_LOCK_GET_HPKE_PUB_KEY: [
    {name: "reserved", type: "u32", desc: "Reserved (0)"},
    {name: "hpke_handle", type: "u32", desc: "HPKE handle"},
  ],

  OCP_LOCK_CLEAR_KEY_CACHE: [
    {name: "reserved", type: "u32", desc: "Reserved (0)"},
    {name: "cmd_timeout", type: "u32", desc: "Command timeout", default: 1000000},
  ],

  OCP_LOCK_INITIALIZE_MEK_SECRET: [
    {name: "reserved", type: "u32", desc: "Reserved (0)"},
    {name: "sek", type: "hex", size: 32, desc: "Storage encryption key secret (SEK)", default: "11".repeat(32)},
    {name: "dpk", type: "hex", size: 32, desc: "Data protection key (DPK)", default: "22".repeat(32)},
  ],

  OCP_LOCK_MIX_MPK: [
    {name: "reserved", type: "u32", desc: "Reserved (0)"},
    {name: "enabled_mpk", type: "hex", size: WRAPPED_KEY_SIZE, desc: "Enabled MPK, from OCP_LOCK_ENABLE_MPK"},
  ],

  OCP_LOCK_DERIVE_MEK: [
    {name: "reserved", type: "u32", desc: "Reserved (0)"},
    {name: "mek_checksum", type: "hex", size: 16, desc: "MEK checksum (zeros to skip the check)"},
    {name: "metadata", type: "hex", size: 20, desc: "Encryption engine metadata"},
    {name: "aux_metadata", type: "hex", size: 32, desc: "Encryption engine auxiliary metadata"},
    {name: "cmd_timeout", type: "u32", desc: "Command timeout", default: 1000000},
  ],

  OCP_LOCK_GENERATE_MPK: [
    {name: "reserved", type: "u32", desc: "Reserved (0)"},
    {name: "sek", type: "hex", size: 32, desc: "Storage encryption key secret (SEK)", default: "11".repeat(32)},
    {name: "metadata_len", type: "u32", desc: "MPK metadata size"},
    {name: "metadata", type: "hex", size: 32, desc: "MPK metadata"},
    ...SEALED_ACCESS_KEY,
  ],

  OCP_LOCK_REWRAP_MPK: [
    {name: "reserved", type: "u32", desc: "Reserved (0)"},
    {name: "sek", type: "hex", size: 32, desc: "Storage encryption key secret (SEK)", default: "11".repeat(32)},
    {name: "current_locked_mpk", type: "hex", size: WRAPPED_KEY_SIZE, desc: "Current locked MPK"},
    ...SEALED_ACCESS_KEY,
    {name: "new_ak_ciphertext", type: "hex", size: 48, desc: "New access key ciphertext and tag"},
  ],

  OCP_LOCK_ENABLE_MPK: [
    {name: "reserved", type: "u32", desc: "Reserved (0)"},
    {name: "sek", type: "hex", size: 32, desc: "Storage encryption key secret (SEK)", default: "11".repeat(32)},
    ...SEALED_ACCESS_KEY,
    {name: "locked_mpk", type: "hex", size: WRAPPED_KEY_SIZE, desc: "Locked MPK"},
  ],

  OCP_LOCK_TEST_ACCESS_KEY: [
    {name: "reserved", type: "u32", desc: "Reserved (0)"},
    {name: "sek", type: "hex", size: 32, desc: "Storage encryption key secret (SEK)", default: "11".repeat(32)},
    {name: "nonce", type: "hex", size: 32, desc: "Nonce (32 bytes)"},
    {name: "locked_mpk", type: "hex", size: WRAPPED_KEY_SIZE, desc: "Locked MPK"},
    ...SEALED_ACCESS_KEY,
  ],

  OCP_LOCK_UNLOAD_MEK: [
    {name: "reserved", type: "u32", desc: "Reserved (0)"},
    {name: "metadata", type: "hex", size: 20, desc: "Encryption engine metadata"},
    {name: "cmd_timeout", type: "u32", desc: "Command timeout", default: 1000000},
  ],

  OCP_LOCK_LOAD_MEK: [
    {name: "reserved", type: "u32", desc: "Reserved (0)"},
    {name: "metadata", type: "hex", size: 20, desc: "Encryption engine metadata"},
    {name: "aux_metadata", type: "hex", size: 32, desc: "Encryption engine auxiliary metadata"},
    {name: "wrapped_mek", type: "hex", size: WRAPPED_KEY_SIZE, desc: "Wrapped MEK, from OCP_LOCK_GENERATE_MEK"},
    {name: "cmd_timeout", type: "u32", desc: "Command timeout", default: 1000000},
  ],

  OCP_LOCK_LOAD_KAT_MEK: [
    {name: "reserved", type: "u32", desc: "Reserved (0)"},
    {name: "metadata", type: "hex", size: 20, desc: "Encryption engine metadata"},
    {name: "aux_metadata", type: "hex", size: 32, desc: "Encryption engine auxiliary metadata"},
    {name: "cmd_timeout", type: "u32", desc: "Command timeout", default: 1000000},
  ],
};

const SHA_ACC_MESSAGE = {name: "message", type: "sha-acc", desc: "Message, hashed in the SHA accelerator (SHA-384)"};

const without = (cmdKey, name) => COMMAND_FIELDS[cmdKey].filter((f) => f.name !== name);

// Requests that differ on some releases from the ones above, keyed by release
// or by major version. The 1.x layouts are runtime 1.3's.
const RELEASE_FIELDS = {
  "1": {
    ECDSA384_VERIFY: [...without("ECDSA384_SIGNATURE_VERIFY", "hash"), SHA_ACC_MESSAGE],
    LMS_VERIFY: [...without("LMS_SIGNATURE_VERIFY", "hash"), SHA_ACC_MESSAGE],
    MLDSA87_SIGNATURE_VERIFY: [
      {name: "pub_key", type: "hex", size: 2592, desc: "ML-DSA-87 public key"},
      {name: "signature", type: "hex", size: 4627, desc: "ML-DSA-87 signature over the message's SHA-384 digest"},
      {name: "_pad", type: "pad", size: 1},
      SHA_ACC_MESSAGE,
    ],
    SIGN_WITH_EXPORTED_MLDSA: [
      {name: "exported_cdi_handle", type: "hex", size: 32, desc: "Exported CDI handle"},
      {name: "sign_mode", type: "enum", desc: "Input type", options: [
        {value: 0, label: "Message"},
        {value: 1, label: "Mu (64-byte pre-hash)"},
      ]},
      {name: "message_size", type: "u32", desc: "Message size"},
      {name: "message", type: "hex", size: 1024, desc: "Message"},
    ],
    INVOKE_DPE_MLDSA87: COMMAND_FIELDS.INVOKE_DPE_ECC384,
    CERTIFY_KEY_EXTENDED_MLDSA87: COMMAND_FIELDS.CERTIFY_KEY_EXTENDED_ECC384,
    SET_AUTH_MANIFEST: [
      {name: "manifest_size", type: "u32", desc: "Manifest size"},
      {name: "manifest", type: "hex", size: 14336, desc: "Auth manifest data"},
    ],
    AUTHORIZE_AND_STASH: [
      {name: "fw_id", type: "hex", size: 4, desc: "Firmware ID"},
      {name: "measurement", type: "hex", size: 48, desc: "Image digest (SHA-384)"},
      {name: "context", type: "hex", size: 48, desc: "Context (SHA-384)"},
      {name: "svn", type: "u32", desc: "Security Version Number"},
      {name: "flags", type: "u32", desc: "Flags (1 = skip stash)"},
      {name: "source", type: "enum", desc: "Image digest source", options: [
        {value: 1, label: "This request"},
        {value: 2, label: "SHA accelerator"},
      ]},
    ],
  },
  "2.0": {
    CM_SHA: [
      {name: "hash_algorithm", type: "enum", desc: "Hash algorithm", options: HASH_ALGORITHM},
      {name: "input_size", type: "u32", desc: "Input data size"},
      {name: "input", type: "hex", size: 262132, desc: "Input data"},
    ],
    SIGN_WITH_EXPORTED_MLDSA: [
      {name: "exported_cdi_handle", type: "hex", size: 32, desc: "Exported CDI handle"},
      {name: "tbs", type: "hex", size: 64, desc: "TBS digest"},
    ],
  },
};

// The request fields of a command on a release ("2.1"); [] if it has none.
export function fieldsFor(release, cmdKey) {
  const fields = RELEASE_FIELDS[release]?.[cmdKey] ??
    RELEASE_FIELDS[release.split(".")[0]]?.[cmdKey] ??
    COMMAND_FIELDS[cmdKey] ?? [];
  return fields.map((f) => f.options
    ? { ...f, options: f.options.filter((o) => !o.since || compareReleases(release, o.since) >= 0) }
    : f);
}

export function compareReleases(a, b) {
  const pa = a.split(".").map(Number), pb = b.split(".").map(Number);
  return pa[0] - pb[0] || pa[1] - pb[1];
}

const INT_SIZE = { u8: 1, u16: 2, u32: 4, enum: 4 };

// The number of request bytes a field takes.
export function fieldSize(field) {
  if (field.type === "sha-acc") return 0;
  return INT_SIZE[field.type] ?? field.size;
}

export function parseHex(text) {
  const cleaned = text.replace(/[\s,]/g, "");
  if (cleaned.length % 2 !== 0) throw new Error("Hex string must have even number of characters");
  const bytes = new Uint8Array(cleaned.length / 2);
  for (let i = 0; i < cleaned.length; i += 2) {
    const pair = cleaned.substring(i, i + 2);
    if (!/^[0-9a-fA-F]{2}$/.test(pair)) throw new Error(`Invalid hex at position ${i}: "${pair}"`);
    bytes[i / 2] = parseInt(pair, 16);
  }
  return bytes;
}

// Pack a request payload (what follows the checksum). `values` maps field
// names to the text entered for them: a number (decimal or 0x...), or hex for a
// hex field. Fields without a value are zero. Throws if a value does not fit
// its field.
export function packFields(fields, values) {
  const out = new Uint8Array(fields.reduce((n, f) => n + fieldSize(f), 0));
  let offset = 0;
  for (const field of fields) {
    const size = fieldSize(field);
    const text = String(values[field.name] ?? "").trim();
    if (text !== "" && field.type === "hex") {
      const bytes = parseHex(text);
      if (bytes.length > size) {
        throw new Error(`${field.name} is ${bytes.length} bytes; this command takes at most ${size}`);
      }
      out.set(bytes, offset);
    } else if (text !== "" && INT_SIZE[field.type]) {
      const value = Number(text);
      if (!Number.isInteger(value) || value < 0 || value >= 2 ** (8 * size)) {
        throw new Error(`${field.name} must be a whole number from 0 to ${2 ** (8 * size) - 1}`);
      }
      for (let i = 0; i < size; i++) out[offset + i] = Math.floor(value / 2 ** (8 * i)) & 0xff;
    }
    offset += size;
  }
  return out;
}

// Caliptra's request checksum: 0 - (the sum of the command ID's bytes and the
// payload's bytes).
export function calcChecksum(cmdId, payload) {
  let sum = 0;
  for (let i = 0; i < 4; i++) sum += (cmdId >>> (i * 8)) & 0xff;
  for (const b of payload) sum = (sum + b) >>> 0;
  return (0x100000000 - sum) >>> 0;
}

// A request: the checksum, then the payload.
export function makeChecksummedRequest(cmdId, payload) {
  const buf = new Uint8Array(4 + payload.length);
  new DataView(buf.buffer).setUint32(0, calcChecksum(cmdId, payload), true);
  buf.set(payload, 4);
  return buf;
}
