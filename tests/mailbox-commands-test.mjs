// Licensed under the Apache-2.0 license
//
// Checks the emulator page's mailbox commands (www/mailbox-commands.js)
// against every release in www/:
//
//   * the command menu offers every command the release's firmware defines;
//   * each request form has the size and field offsets of the firmware's
//     request struct (www/v<release>/mailbox-layouts.json, which
//     tools/build-mailbox-layouts.py writes);
//   * requests packed by the forms work on the release's default firmware;
//   * the commands listed as the ROM's are the ones its ROM takes, and the
//     flows that start in the ROM work (manufacturing debug unlock, OCP LOCK).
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

import {
  COMMAND_INFO, fieldSize, fieldsFor, makeChecksummedRequest, packFields, resolveIn,
  romCommands, ROM_ONLY_COMMANDS,
} from "../www/mailbox-commands.js";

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
      const kind = { hex: "bytes", pad: null, enum: "u32" }[field.type] ?? field.type;
      if (kind && !outer && field.type !== "pad" && kind !== real.kind) {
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
    const pk = JSON.parse(mod.fw_pk_hashes(self.fw));
    const subsystem = !release.startsWith("1.");
    self.manifest = file("default-soc-manifest.bin");
    self.mcuFw = file("default-mcu-runtime.bin");
    self.emu = new mod.CaliptraEmulator(
      file("default-rom.bin"), pk.vendor_pk_hash, pk.owner_pk_hash, inRom ? undefined : self.fw, self.manifest,
      lifecycle, subsystem, subsystem && release !== "2.0", self.mcuFw, debugIntent, "", false);
    if (self.emu.boot_error()) throw new Error(`${release}: ${self.emu.boot_error()}`);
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

async function check2x(release) {
  const e = await Emulator.boot(release);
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

async function check1x(release) {
  const e = await Emulator.boot(release);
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
for (const release of releases) checkLayouts(release);
if (!layoutsOnly) {
  for (const release of releases) {
    console.log(`${release}: sending commands to the default firmware`);
    await (release.startsWith("1.") ? check1x : check2x)(release);
    console.log(`${release}: sending commands to the ROM`);
    await checkRomCommands(release, romSweep);
    await checkLateLoad(release);
    if (!release.startsWith("1.")) await checkRomFlows2x(release);
  }
}
console.log("Mailbox commands ok.");
