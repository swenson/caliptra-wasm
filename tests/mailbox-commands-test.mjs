// Licensed under the Apache-2.0 license
//
// Checks the emulator page's mailbox commands (www/mailbox-commands.js, and
// www/mcu-mailbox-commands.js for the MCU mailbox) against every release in
// www/:
//
//   * the command menu offers every command the release's firmware defines;
//   * each request form has the size and field offsets of the firmware's
//     request struct (www/v<release>/mailbox-layouts.json and
//     mcu-mailbox-layouts.json, which tools/build-mailbox-layouts.py writes);
//   * requests packed by the forms work on the release's default firmware;
//   * the commands listed as the ROM's are the ones its ROM takes, and the
//     flows that start in the ROM work (manufacturing debug unlock, OCP LOCK);
//   * the default MCU runtime answers the commands on the MCU mailbox;
//   * the emulators stop at the statuses that the page offers to pause at
//     (boot-statuses.json);
//   * www/decode.js reads responses, the key vault, the fuse registers and OTP
//     memory of a booted device.
//
// Usage: node tests/mailbox-commands-test.mjs [--release R]... [--layouts-only] [--rom-sweep]
//
// --rom-sweep also checks that the ROM takes no command missing from its
// list. It boots once per refused command, about a minute per 2.x release.
//
// Run ./build-wasm.sh first. Needs Node 22+ and no npm packages.

import { createHash, createSign, generateKeyPairSync } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { decodeFuses, decodeKeyVault, decodeOtp, decodeResponse } from "../www/decode.js";
import {
  COMMAND_INFO, fieldSize, fieldsFor, makeChecksummedRequest, packFields, resolveIn,
  romCommands, ROM_ONLY_COMMANDS,
} from "../www/mailbox-commands.js";
import { MCU_COMMANDS, mcuFieldsFor, packMcuPayload } from "../www/mcu-mailbox-commands.js";

const WWW = resolve(dirname(fileURLToPath(import.meta.url)), "..", "www");
const readJson = (...p) => JSON.parse(readFileSync(join(WWW, ...p), "utf8"));
const hex = (bytes) => Buffer.from(bytes).toString("hex");

// Commands the firmware defines without a request struct: they take only the
// checksum, or a bare firmware image.
const NO_STRUCT = new Set([
  "CAPABILITIES", "CM_CLEAR", "CM_STATUS", "DISABLE_ATTESTATION", "FIRMWARE_LOAD", "FIRMWARE_VERIFY",
  "GET_IDEV_ECC384_INFO", "GET_IDEV_INFO", "GET_IDEV_MLDSA87_INFO", "GET_MCU_FW_SIZE", "GET_PCR_LOG",
  "RI_DOWNLOAD_ENCRYPTED_FIRMWARE", "RI_DOWNLOAD_FIRMWARE", "SELF_TEST_GET_RESULTS", "SELF_TEST_START",
  "SHUTDOWN", "VERSION",
]);

// MCU requests that the MCU mailbox menu leaves out.
const MCU_NOT_IN_MENU = new Set([
  // Sent inside MC_AUTHORIZED_COMMAND, with a signature.
  "MC_AUTH_SET_CERT_CHAIN", "MC_FE_PROG", "MC_FUSE_INCREASE_MIN_SVN", "MC_FUSE_LOCK_PARTITION", "MC_FUSE_READ",
  "MC_FUSE_REVOKE_VENDOR_PK_HASH", "MC_FUSE_REVOKE_VENDOR_PUB_KEY", "MC_FUSE_WRITE", "MC_GET_AUTH_CMD_CHALLENGE",
  "MC_PROVISION_OWNER_PK_HASH", "MC_PROVISION_VENDOR_PK_HASH",
  // Not built into the default MCU runtime.
  "MC_DEVICE_OWNERSHIP_TRANSFER", "MC_DPE_SIGNER_CONTEXT_CERT", "MC_DPE_SIGNER_CONTEXT_SIGN",
  "MC_EXPORT_ATTESTED_CSR", "MC_FIPS_PERIODIC_ENABLE", "MC_FIPS_PERIODIC_STATUS", "MC_HEK_STATUS", "MC_OCP_LOCK",
]);

const idsByName = (idToName) =>
  Object.fromEntries(Object.entries(idToName).map(([id, name]) => [name, parseInt(id, 16) >>> 0]));

// ------------------------------------------------------------------- layouts

// Differences between a form and a request struct.
function compareLayout(fields, layout) {
  const problems = [];
  const atOffset = new Map(layout.fields.map(([name, offset, size, kind]) => [offset, { name, size, kind }]));
  let offset = 4; // after the checksum
  for (const field of fields) {
    if (field.type === "sha-acc") continue;
    const size = fieldSize(field);
    const real = atOffset.get(offset);
    if (!real) {
      problems.push(`${field.name} starts at ${offset}, inside another field`);
    } else {
      // A hex field may cover a whole nested struct.
      const outer = real.name.slice(0, field.name.length + 1) === `${field.name}.`;
      if (real.name !== field.name && !outer) problems.push(`${field.name} is where ${real.name} belongs`);
      if (!outer && real.size !== size) problems.push(`${field.name} is ${size} bytes, not ${real.size}`);
      const kinds = { hex: ["bytes", "u32[]"], enum: ["u32"] }[field.type] ?? [field.type];
      if (!outer && field.type !== "pad" && !kinds.includes(real.kind)) {
        problems.push(`${field.name} is entered as ${field.type}, but is ${real.kind}`);
      }
    }
    offset += size;
  }
  if (offset !== layout.size) problems.push(`the request is ${offset} bytes, not ${layout.size}`);
  return problems;
}

function checkLayouts(release) {
  const commands = idsByName(readJson(`v${release}`, "mailbox-commands.json"));
  const layouts = readJson(`v${release}`, "mailbox-layouts.json");
  const problems = [];
  const covered = new Set();
  let compared = 0;
  for (const cmdKey of Object.keys(COMMAND_INFO)) {
    const id = resolveIn(commands, cmdKey);
    if (id === undefined) continue;
    const name = cmdKey in commands ? cmdKey : Object.keys(commands).find((n) => commands[n] === id);
    covered.add(name);
    const fields = fieldsFor(release, cmdKey);
    if (fields.length && !COMMAND_INFO[cmdKey].hasInput) problems.push(`${cmdKey}: has fields but hasInput is false`);
    if (!layouts[name]) {
      if (!NO_STRUCT.has(name)) problems.push(`${cmdKey}: no request struct found for ${name}`);
      if (fields.length) problems.push(`${cmdKey}: has fields, but ${name} has no request struct`);
      continue;
    }
    compared++;
    for (const p of compareLayout(fields, layouts[name])) problems.push(`${cmdKey}: ${p}`);
  }
  for (const name of Object.keys(commands)) if (!covered.has(name)) problems.push(`${name} is not in the menu`);
  // On 1.x the page also offers older runtime releases.
  if (existsSync(join(WWW, `v${release}`, "firmware.json"))) {
    for (const fw of readJson(`v${release}`, "firmware.json").firmware) {
      const list = idsByName(fw.mailbox_commands ?? {});
      const known = new Set(Object.keys(COMMAND_INFO).map((k) => resolveIn(list, k)));
      for (const [name, id] of Object.entries(list)) {
        if (!known.has(id) && !name.startsWith("TEST_ONLY_")) problems.push(`${name} of runtime ${fw.version} is not in the menu`);
      }
    }
  }
  if (problems.length) throw new Error(`${release} mailbox commands:\n  ${problems.join("\n  ")}`);
  console.log(`${release}: ${covered.size} commands, ${compared} request forms match the firmware`);
}

function checkMcuLayouts(release) {
  const layouts = readJson(`v${release}`, "mcu-mailbox-layouts.json");
  const problems = [];
  for (const cmdKey of Object.keys(MCU_COMMANDS)) {
    if (cmdKey === "MC_AUTHORIZED_COMMAND") continue; // an envelope, without a struct
    const layout = layouts[cmdKey];
    if (!layout) {
      problems.push(`${cmdKey} is in the menu, but the release lacks it`);
      continue;
    }
    if (layout.id !== MCU_COMMANDS[cmdKey].id) problems.push(`${cmdKey} has the wrong ID`);
    let fields = mcuFieldsFor(release, cmdKey);
    if (MCU_COMMANDS[cmdKey].wrapped) {
      fields = [{ name: "hdr.chksum", type: "u32" }, ...fields].map((f) => ({ ...f, name: `token.${f.name}` }));
    }
    for (const p of compareLayout(fields, layout)) problems.push(`${cmdKey}: ${p}`);
  }
  for (const name of Object.keys(layouts)) {
    if (!(name in MCU_COMMANDS) && !MCU_NOT_IN_MENU.has(name)) problems.push(`${name} is not in the menu`);
  }
  if (problems.length) throw new Error(`${release} MCU mailbox commands:\n  ${problems.join("\n  ")}`);
  console.log(`${release}: ${Object.keys(MCU_COMMANDS).length} MCU mailbox commands match the firmware`);
}

function checkMenu() {
  const html = readFileSync(join(WWW, "index.html"), "utf8");
  const select = html.slice(html.indexOf('<select id="mbox-cmd"'));
  const options = [...select.slice(0, select.indexOf("</select>")).matchAll(/<option value="(\w+)"/g)].map((m) => m[1]);
  const commands = Object.keys(COMMAND_INFO);
  const missing = commands.filter((c) => !options.includes(c));
  // CM_SHA_HASH runs several commands.
  const unknown = options.filter((o) => !commands.includes(o) && o !== "CM_SHA_HASH");
  if (missing.length || unknown.length) {
    throw new Error(`command menu: missing ${missing.join(", ") || "none"}; unknown ${unknown.join(", ") || "none"}`);
  }
}

// ------------------------------------------------------------------ firmware

// The core emulator of a release, with its default images.
class Emulator {
  // Boot to the runtime.
  static async boot(release) {
    const self = await Emulator.create(release);
    self.waitForRuntime();
    return self;
  }

  // Start the ROM without firmware.
  static bootRom(release, options = {}) {
    return Emulator.create(release, { ...options, inRom: true });
  }

  static async create(release, { inRom = false, lifecycle = "production", debugIntent = false } = {}) {
    const dir = join(WWW, `v${release}`);
    const file = (n) => (existsSync(join(dir, n)) ? new Uint8Array(readFileSync(join(dir, n))) : undefined);
    const mod = await import(pathToFileURL(join(dir, "caliptra_wasm_demo.js")));
    mod.initSync({ module: file("caliptra_wasm_demo_bg.wasm") });
    const self = new Emulator();
    self.release = release;
    self.commands = idsByName(readJson(`v${release}`, "mailbox-commands.json"));
    self.fw = file("default-fw.bin");
    self.pkHashes = mod.fw_pk_hashes(self.fw);
    const pk = JSON.parse(self.pkHashes);
    const subsystem = !release.startsWith("1.");
    self.manifest = file("default-soc-manifest.bin");
    self.mcuFw = file("default-mcu-runtime.bin");
    self.emu = new mod.CaliptraEmulator(
      file("default-rom.bin"), pk.vendor_pk_hash, pk.owner_pk_hash, inRom ? undefined : self.fw, self.manifest,
      lifecycle, subsystem, subsystem && release !== "2.0", self.mcuFw, debugIntent, "", false);
    return self;
  }

  waitForRuntime() {
    this.stepUntil(() => this.emu.ready_for_runtime(), "the runtime");
    this.emu.step(2_000_000);
  }

  loadFirmware() {
    this.emu.load_firmware(this.fw, this.manifest, this.mcuFw);
    this.waitForRuntime();
  }

  // The name of the fatal error Caliptra has stopped with, or null.
  fatalError() {
    const code = JSON.parse(this.emu.get_error_registers()).cptra_fw_error_fatal;
    if (parseInt(code, 16) === 0) return null;
    return readJson(`v${this.release}`, "error-codes.json").caliptra[code]?.name ?? code;
  }

  stepUntil(done, what) {
    const limit = Number(this.emu.total_steps()) + 400_000_000;
    while (!done()) {
      if (Number(this.emu.total_steps()) > limit) throw new Error(`${this.release}: timed out waiting for ${what}`);
      if (this.emu.boot_error()) throw new Error(`${this.release}: ${this.emu.boot_error()}`);
      this.emu.step(50_000);
    }
  }

  // Send a command as the page's form does and return the response.
  // `hash: false` leaves the SHA accelerator alone (the ROM holds its lock).
  send(cmdKey, values = {}, { hash = true } = {}) {
    const fields = fieldsFor(this.release, cmdKey);
    const filled = Object.fromEntries(fields.map((f) => [f.name, f.options ? f.options[0].value : f.default ?? ""]));
    for (const name of Object.keys(values)) if (!(name in filled)) throw new Error(`${cmdKey} has no field ${name}`);
    const all = { ...filled, ...values };
    for (const f of fields) if (hash && f.type === "sha-acc") this.emu.sha_acc_hash_sha384(Buffer.from(all[f.name], "hex"));
    const id = resolveIn(this.commands, cmdKey);
    return this.sendRaw(id, cmdKey, makeChecksummedRequest(id, packFields(fields, all)));
  }

  sendRaw(id, cmdKey, request) {
    this.emu.mailbox_start(id, request);
    this.stepUntil(() => !this.emu.mailbox_busy(), cmdKey);
    const resp = this.emu.mailbox_finish();
    this.emu.step(200_000);
    return resp && new Uint8Array(resp);
  }

  // The error a command is expected to fail with.
  sendError(cmdKey, values) {
    try {
      this.send(cmdKey, values);
    } catch (e) {
      return String(e);
    }
    throw new Error(`${this.release}: ${cmdKey} succeeded, but should have failed`);
  }
}

function expect(ok, what) {
  if (!ok) throw new Error(`failed: ${what}`);
  console.log(`  ${what}`);
}

// Whether a mailbox error is the given firmware error. Releases report it by
// name or by number.
function isError(release, message, name) {
  if (message.includes(name)) return true;
  const code = message.match(/\((\d+)\)/);
  const key = code && `0x${(Number(code[1]) >>> 0).toString(16).padStart(8, "0")}`;
  return readJson(`v${release}`, "error-codes.json").caliptra[key]?.name === name;
}

// Send the commands listed as the ROM's, or with `sweep` every command of the
// release, to its ROM and compare the ones it takes with the list.
async function checkRomCommands(release, sweep) {
  const commands = idsByName(readJson(`v${release}`, "mailbox-commands.json"));
  // 1.0's default ROM predates GET_IDEV_CSR, which ROM 1.2 added.
  const listed = romCommands(release).filter((c) => !(release === "1.0" && c === "GET_IDEV_ECC384_CSR"));
  const taken = [];
  let e = null;
  for (const cmdKey of sweep ? Object.keys(COMMAND_INFO) : listed) {
    if (resolveIn(commands, cmdKey) === undefined) continue;
    e ??= await Emulator.bootRom(release);
    let error = "";
    try {
      e.send(cmdKey, {}, { hash: false });
    } catch (err) {
      error = String(err);
    }
    if (!isError(release, error, "FW_PROC_MAILBOX_INVALID_COMMAND")) taken.push(cmdKey);
    if (e.fatalError() || cmdKey.includes("FIRMWARE")) {
      e.emu.free();
      e = null;
    }
  }
  const missing = taken.filter((c) => !listed.includes(c));
  const extra = listed.filter((c) => !taken.includes(c));
  if (missing.length || extra.length) {
    throw new Error(`${release} ROM commands: not listed ${missing.join(", ") || "none"}; ` +
      `listed but not taken ${extra.join(", ") || "none"}`);
  }
  console.log(`  the ROM takes the ${taken.length} commands listed for it`);
}

// Wait in the ROM for longer than a boot takes, then load the firmware. The ROM
// starts its watchdog if debug is locked (the debug intent strap).
async function checkLateLoad(release) {
  const e = await Emulator.bootRom(release, { debugIntent: true });
  e.emu.step(60_000_000);
  e.loadFirmware();
  expect(!e.fatalError(), "the firmware boots after a long wait in the ROM");
}

async function checkRomFlows2x(release) {
  // Manufacturing debug unlock, with the right token and a wrong one.
  const unlock = { lifecycle: "manufacturing", debugIntent: true };
  let e = await Emulator.bootRom(release, unlock);
  e.emu.set_manuf_dbg_unlock_req(true);
  e.send("MANUF_DEBUG_UNLOCK_REQ_TOKEN");
  expect(e.emu.manuf_dbg_unlock_success() && !e.fatalError(), "MANUF_DEBUG_UNLOCK_REQ_TOKEN unlocks with the default token");
  e.loadFirmware();
  expect(!e.fatalError(), "the firmware boots after a debug unlock");
  e = await Emulator.bootRom(release, unlock);
  e.emu.set_manuf_dbg_unlock_req(true);
  e.send("MANUF_DEBUG_UNLOCK_REQ_TOKEN", { token: "00".repeat(32) });
  expect(!e.emu.manuf_dbg_unlock_success() && e.fatalError() === "SS_DBG_UNLOCK_MANUF_INVALID_TOKEN",
    "MANUF_DEBUG_UNLOCK_REQ_TOKEN rejects a wrong token");

  // OCP LOCK: the MEK needs the HEK, which is reported in the ROM.
  if (release === "2.0") return;
  e = await Emulator.bootRom(release);
  e.send("OCP_LOCK_REPORT_HEK_METADATA");
  e.loadFirmware();
  e.send("OCP_LOCK_INITIALIZE_MEK_SECRET");
  expect(e.send("OCP_LOCK_DERIVE_MEK").length === 28, "OCP_LOCK_DERIVE_MEK after reporting the HEK in the ROM");
}

// Stop at each status the page offers, in its order, except those that a plain
// boot does not reach. Then stop at some that mailbox commands lead to.
async function checkPauses(release) {
  const NOT_IN_BOOT = /Csr|Hek|StableOwner|UpdateReset|SelfTest/;
  const e = await Emulator.create(release);
  const { emu, commands } = e;
  const groups = readJson(`v${release}`, "boot-statuses.json").filter((g) => g.register === "caliptra");
  const statuses = new Map(groups.flatMap((g) => g.statuses));
  const stopAt = (name, limit) => {
    emu.set_pause_status(statuses.get(name));
    const end = Number(emu.total_steps()) + limit;
    while (!emu.paused_at_status()) {
      if (Number(emu.total_steps()) > end) throw new Error(`${release}: did not stop at ${name}`);
      emu.step(50_000);
    }
  };
  const inBoot = [...statuses.keys()].filter((name) => !NOT_IN_BOOT.test(name));
  for (const name of inBoot) stopAt(name, 10_000_000);
  emu.set_pause_status();
  emu.step(2_000_000);
  expect(emu.ready_for_runtime() && !emu.paused_at_status(), `stops at ${inBoot.length} statuses on the way to the runtime`);

  // The self test runs once the response to its command was read.
  emu.mailbox_start(commands.SELF_TEST_START, makeChecksummedRequest(commands.SELF_TEST_START, new Uint8Array(0)));
  e.stepUntil(() => !emu.mailbox_busy(), "SELF_TEST_START");
  emu.mailbox_finish();
  stopAt("RtFipSelfTestStarted", 10_000_000);
  stopAt("RtFipSelfTestComplete", 100_000_000);
  if (release.startsWith("1.")) {
    emu.step(2_000_000);
    emu.mailbox_start(commands.FIRMWARE_LOAD, e.fw);
    for (const name of ["UpdateResetStarted", "UpdateResetComplete", "RtReadyForCommands"]) stopAt(name, 20_000_000);
  }
  console.log("  stops at statuses that mailbox commands lead to");
}

// Check decoded rows ({name, text, note}) by name: each must read "text note".
function expectRows(rows, want, what) {
  for (const [name, re] of Object.entries(want)) {
    const row = rows.find((r) => r.name === name);
    const got = row && `${row.text} ${row.note ?? ""}`;
    if (!re.test(got)) throw new Error(`${what}: ${name} reads ${got}, not ${re}`);
  }
  console.log(`  ${what} decodes`);
}

// The page's view of responses and of the booted device's state.
function checkDecoding(e) {
  const { release, emu } = e;
  const oneX = release.startsWith("1.");
  const layouts = readJson(`v${release}`, "mailbox-responses.json");
  const errors = readJson(`v${release}`, "error-codes.json").caliptra;
  const decode = (cmdKey, values) => {
    const id = resolveIn(e.commands, cmdKey);
    const layout = Object.values(layouts).find((l) => l.id === id);
    return decodeResponse(cmdKey, layout, e.send(cmdKey, values), (code) => errors[code]);
  };
  // 1.x boots an official firmware release; the others are built from source.
  const version = readJson(`v${release}`, "build-info.json").default_firmware ?? release;
  expectRows(decode("VERSION"), {
    fips_status: /^0 approved/, name: /^Caliptra RTM/, fips_rev: new RegExp(`firmware ${version}\\.\\d+$`),
  }, "VERSION");
  const pk = /^[0-9a-f]{96} 48 bytes$/;
  expectRows(decode("FW_INFO"), {
    attestation_disabled: /^0 no$/, rom_sha256_digest: /^[0-9a-f]{64} 32 bytes$/, ...(oneX ? {} : { most_recent_fw_error: /^0x00000000 none$/ }),
  }, "FW_INFO");
  expectRows(decode("GET_LDEV_ECC384_CERT"), { data: /^-----BEGIN CERTIFICATE-----[^]*certificate, \d+ bytes$/ }, "GET_LDEV_ECC384_CERT");
  if (!oneX) {
    expectRows(decode("GET_IDEV_ECC384_INFO"), { idev_pub_x: pk, idev_pub_y: pk }, "GET_IDEV_ECC384_INFO");
    expectRows(decode("GET_PCR_LOG"), { data: /vendor public key hash, PCRs 0, 1\n/ }, "GET_PCR_LOG");
  }

  const vault = decodeKeyVault(emu.get_keyvault(), release);
  // The ROM's LDevID and FMC alias private keys.
  for (const slot of [5, 7]) {
    const key = vault.keys.find((k) => k.slot === slot);
    if (key?.uses.join() !== "ECC private key" || key.size !== 48 || key.value.length !== 96) {
      throw new Error(`key slot ${slot} reads ${JSON.stringify(key)}`);
    }
  }
  const quote = hex(e.send(oneX ? "QUOTE_PCRS" : "QUOTE_PCRS_ECC384").slice(8, 56));
  expect(vault.pcrs[0].value === quote && vault.pcrs[0].locks.join() === "clear", "the key vault decodes, and PCR 0 is the quoted one");
  const pkHash = oneX ? "fuse_key_manifest_pk_hash" : "fuse_vendor_pk_hash";
  expectRows(decodeFuses(emu.get_fuse_registers(), release), {
    [pkHash]: new RegExp(`^${JSON.parse(e.pkHashes).vendor_pk_hash} `),
    fuse_lms_revocation: /none revoked$/,
    fuse_runtime_svn: /^0 bits burned: none$/,
  }, "the fuse registers");
}

// OTP memory of a device with fuses set, against its fuse registers.
function checkOtp(release, emu) {
  const partitions = decodeOtp(readJson(`v${release}`, "otp-map.json"), emu.get_otp_memory());
  const rows = partitions.flatMap((p) => p.rows);
  const registers = decodeFuses(emu.get_fuse_registers(), release);
  const register = (name) => new RegExp(`^${registers.find((r) => r.name === name).text}( |$)`);
  expectRows(rows, {
    cptra_core_vendor_pk_hash_0: register("fuse_vendor_pk_hash"),
    vendor_pqc_key_type_0: /^ML-DSA-87/,
    cptra_core_runtime_svn: /^3 bits burned: 0–2$/,
    cptra_core_idevid_cert_idevid_attr: register("fuse_idevid_cert_attr"),
    cptra_core_idevid_manuf_hsm_identifier: /^00112233445566778899aabbccddeeff /,
    cptra_core_soc_stepping_id: register("fuse_soc_stepping_id"),
    cptra_core_anti_rollback_disable: /^1 yes$/,
    vendor_ecc_revocation_0: register("fuse_ecc_revocation"),
  }, "OTP memory");
  expectRows(registers, {
    fuse_runtime_svn: /^3 bits burned: 0–2$/,
    fuse_ecc_revocation: /revoked: 3$/,
    fuse_idevid_cert_attr: /serial number a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4$/,
  }, "the fuse registers the MCU ROM filled");
  const { blank } = partitions.find((p) => p.name === "vendor_revocations_prod");
  expect(blank.some((n) => /^vendor_ecc_revocation_1–\d+$/.test(n)), "blank OTP fuses are listed together");
}

async function check2x(release) {
  const e = await Emulator.boot(release);
  checkDecoding(e);
  for (const cmdKey of ROM_ONLY_COMMANDS) {
    if (resolveIn(e.commands, cmdKey) === undefined) continue;
    if (!isError(release, e.sendError(cmdKey), "RUNTIME_UNIMPLEMENTED_COMMAND")) {
      throw new Error(`${release}: the runtime takes ${cmdKey}, which is listed as ROM only`);
    }
  }
  const CMK = [8, 136];

  // An AES key, imported and generated, encrypts and decrypts.
  const imported = hex(e.send("CM_IMPORT", { key_usage: 2, input_size: 32, input: "07".repeat(32) }).slice(...CMK));
  const generated = hex(e.send("CM_KEY_GEN", { key_usage: 2, key_size: 32 }).slice(...CMK));
  for (const [what, cmk] of [["imported", imported], ["generated", generated]]) {
    const enc = e.send("CM_AES_ENCRYPT_INIT", { cmk, mode: 1, plaintext_size: 16, plaintext: "41".repeat(16) });
    const iv = hex(enc.slice(164, 180));
    const ciphertext = hex(enc.slice(184, 200));
    const dec = e.send("CM_AES_DECRYPT_INIT", { cmk, mode: 1, iv, ciphertext_size: 16, ciphertext });
    expect(hex(dec).endsWith("41".repeat(16)), `AES-CBC round trip with an ${what} key`.replace("an g", "a g"));
  }
  expect(e.send("CM_ECDH_GENERATE").length > 96, "CM_ECDH_GENERATE returns exchange data");

  // ML-DSA CertifyKey, whole and in chunks.
  const handles = { max_size: 1024, flags: 0x80000000 };
  const chunk = e.send("CERTIFY_KEY_CHUNKS", handles);
  const view = new DataView(chunk.buffer);
  expect(view.getUint32(24, true) === 1024 && view.getUint32(28, true) > 1024, "CERTIFY_KEY_CHUNKS returns the first 1024 bytes");
  expect(isError(release, e.sendError("REVOKE_EXPORTED_CDI_HANDLE"), "RUNTIME_REVOKE_EXPORTED_CDI_HANDLE_NOT_FOUND"),
    "REVOKE_EXPORTED_CDI_HANDLE looks up the handle");

  // The default bundle, as a bare image.
  const verify = e.sendRaw(COMMAND_INFO.FIRMWARE_VERIFY.id, "FIRMWARE_VERIFY", e.fw);
  expect(new DataView(verify.buffer).getUint32(8, true) === 0xdeadc0de, "FIRMWARE_VERIFY accepts the default firmware");

  const manifest = readFileSync(join(WWW, `v${release}`, "default-soc-manifest.bin"));
  e.send("VERIFY_AUTH_MANIFEST", { manifest_size: manifest.length, manifest: hex(manifest) });
  expect(true, `VERIFY_AUTH_MANIFEST accepts the default SoC manifest (${manifest.length} bytes)`);

  if (release !== "2.0") {
    expect(e.send("OCP_LOCK_LOAD_KAT_MEK").length === 12, "OCP_LOCK_LOAD_KAT_MEK");
  }
}

// Boot the default firmware in MCU mode and use the MCU mailbox.
async function checkMcuMailbox(release) {
  const dir = join(WWW, `v${release}`);
  const file = (n) => new Uint8Array(readFileSync(join(dir, n)));
  const mod = await import(pathToFileURL(join(dir, "caliptra_wasm_demo.js")));
  mod.initSync({ module: file("caliptra_wasm_demo_bg.wasm") });
  const emu = new mod.McuEmulator(
    file("default-rom.bin"), file("default-fw.bin"), file("default-soc-manifest.bin"),
    file("default-mcu-rom.bin"), file("default-mcu-runtime.bin"), false, JSON.stringify({
      fw_svn: [7, 0, 0, 0], soc_stepping_id: 0x1234, anti_rollback_disable: true, fuse_ecc_revocation: 8,
      idevid_manuf_hsm_id: "00112233445566778899aabbccddeeff",
      idevid_cert_attr: "12" + "00".repeat(43) + "01000000" + "a1b2c3d4".repeat(4) + "00".repeat(32),
    }));
  const stepUntil = (done, what) => {
    const limit = Number(emu.total_steps()) + 400_000_000;
    while (!done()) {
      if (Number(emu.total_steps()) > limit) throw new Error(`${release}: timed out waiting for ${what}`);
      emu.step(50_000);
    }
  };
  const start = (cmdKey, values = {}) => {
    const fields = mcuFieldsFor(release, cmdKey);
    const filled = Object.fromEntries(fields.map((f) => [f.name, f.options ? f.options[0].value : f.default ?? ""]));
    const { id } = MCU_COMMANDS[cmdKey];
    emu.mcu_mailbox_start(id, makeChecksummedRequest(id, packMcuPayload(release, cmdKey, { ...filled, ...values })));
  };
  const finish = (cmdKey) => {
    stepUntil(() => !emu.mcu_mailbox_busy(), cmdKey);
    const resp = emu.mcu_mailbox_finish();
    return resp && new Uint8Array(resp);
  };
  const send = (cmdKey, values) => {
    start(cmdKey, values);
    return finish(cmdKey);
  };
  const error = (fn) => {
    try {
      fn();
    } catch (e) {
      return String(e);
    }
    return "";
  };

  expect(error(() => start("MC_FIRMWARE_VERSION")).includes("does not take commands yet"),
    "a command before the MCU runtime is up is refused");
  stepUntil(() => emu.mcu_mailbox_ready(), "the MCU mailbox");
  checkOtp(release, emu);
  expect(!emu.mcu_mailbox_busy() && error(() => emu.mcu_mailbox_finish()).includes("no finished command"),
    "the mailbox is idle before the first command");
  start("MC_FIRMWARE_VERSION", { index: 1 });
  expect(error(() => start("MC_FIRMWARE_VERSION")).includes("has not finished"), "a second command is refused");
  const responses = readJson(`v${release}`, "mcu-mailbox-responses.json");
  expectRows(decodeResponse("MC_FIRMWARE_VERSION", responses.MC_FIRMWARE_VERSION, finish("MC_FIRMWARE_VERSION")),
    { version: /^\d+\.\d+\.\d+ 5 bytes$/ }, "MC_FIRMWARE_VERSION after a refused command");

  // Every command whose defaults make a valid request.
  for (const cmdKey of [
    "MC_DEVICE_CAPABILITIES", "MC_GET_LOG", "MC_CLEAR_LOG", "MC_FE_STATUS", "MC_VENDOR_PK_HASH_STATUS",
    "MC_GET_DPE_CERTIFICATE_CHAIN", "MC_GET_CERT_CHAIN_INFO", "MC_GET_CERT_CHAIN", "MC_GET_ATTESTATION",
    "MC_CM_STATUS", "MC_SHA_INIT", "MC_RANDOM_GENERATE", "MC_ECDH_GENERATE", "MC_AUTHORIZED_COMMAND",
  ]) {
    const resp = send(cmdKey);
    expect(resp?.length >= 8, `${cmdKey} (${resp?.length} bytes)`);
  }
  const cmk = hex(send("MC_IMPORT", { key_usage: 2, input_size: 32, input: "07".repeat(32) }).slice(8, 136));
  const enc = send("MC_AES_ENCRYPT_INIT", { cmk, mode: 1, plaintext_size: 16, plaintext: "41".repeat(16) });
  const dec = send("MC_AES_DECRYPT_INIT", {
    cmk, mode: 1, iv: hex(enc.slice(164, 180)), ciphertext_size: 16, ciphertext: hex(enc.slice(184, 200)),
  });
  expect(hex(dec).endsWith("41".repeat(16)), "AES-CBC round trip through the MCU");
  expect(error(() => send("MC_ECDSA384_SIG_VERIFY")).includes("MCU mailbox error"), "a failed command reports an error");
  expect(send("MC_CM_STATUS").length > 8, "commands work after a failure");
  const eat = send("MC_GET_ATTESTATION", { evidence_format: 1 }).slice(16);
  expect(hex(eat).startsWith("d9d9f7"), `MC_GET_ATTESTATION returns an OCP EAT (${eat.length} bytes of CBOR)`);
  // Caliptra runs the self test after the command returns.
  send("MC_FIPS_SELF_TEST_START");
  stepUntil(() => !error(() => send("MC_FIPS_SELF_TEST_GET_RESULTS")), "the self test");
}

async function check1x(release) {
  const e = await Emulator.boot(release);
  checkDecoding(e);
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-384" });
  const message = Buffer.from("caliptra-wasm ECDSA384_VERIFY");
  const sig = createSign("sha384").update(message).sign({ key: privateKey, dsaEncoding: "ieee-p1363" });
  const jwk = publicKey.export({ format: "jwk" });
  const coord = (s) => Buffer.from(s, "base64url").toString("hex");
  const values = {
    pub_key_x: coord(jwk.x), pub_key_y: coord(jwk.y),
    signature_r: hex(sig.subarray(0, 48)), signature_s: hex(sig.subarray(48)),
  };
  expect(e.send("ECDSA384_VERIFY", { ...values, message: hex(message) }).length === 8, "ECDSA384_VERIFY accepts a signature");
  const err = e.sendError("ECDSA384_VERIFY", { ...values, message: hex(createHash("sha384").update("x").digest()) });
  expect(isError(release, err, "RUNTIME_ECDSA_VERIFY_FAILED"), "ECDSA384_VERIFY rejects another message");
  expect(isError(release, e.sendError("LMS_VERIFY"), "RUNTIME_LMS_VERIFY_INVALID_LMS_ALGORITHM"), "LMS_VERIFY reads the request");
  expect(isError(release, e.sendError("REVOKE_EXPORTED_CDI_HANDLE"), "RUNTIME_REVOKE_EXPORTED_CDI_HANDLE_NOT_FOUND"),
    "REVOKE_EXPORTED_CDI_HANDLE looks up the handle");
}

// ---------------------------------------------------------------------- main

const args = process.argv.slice(2);
let releases = [];
let layoutsOnly = false;
let romSweep = false;
for (let i = 0; i < args.length; i++) {
  if (args[i] === "--release") releases.push(args[++i]);
  else if (args[i] === "--layouts-only") layoutsOnly = true;
  else if (args[i] === "--rom-sweep") romSweep = true;
  else {
    console.log("usage: mailbox-commands-test.mjs [--release R]... [--layouts-only] [--rom-sweep]");
    process.exit(args[i] === "-h" || args[i] === "--help" ? 0 : 1);
  }
}
if (releases.length === 0) releases = readJson("versions.json").releases;

checkMenu();
for (const release of releases) {
  checkLayouts(release);
  if (!release.startsWith("1.")) checkMcuLayouts(release);
}
if (!layoutsOnly) {
  for (const release of releases) {
    console.log(`${release}: sending commands to the default firmware`);
    await (release.startsWith("1.") ? check1x : check2x)(release);
    console.log(`${release}: sending commands to the ROM`);
    await checkRomCommands(release, romSweep);
    await checkLateLoad(release);
    await checkPauses(release);
    if (release.startsWith("1.")) continue;
    await checkRomFlows2x(release);
    console.log(`${release}: sending commands to the MCU`);
    await checkMcuMailbox(release);
  }
}
console.log("Mailbox commands ok.");
