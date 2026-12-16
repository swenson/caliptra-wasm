// Caliptra WASM Emulator - JavaScript glue
//
// Each Caliptra release has its own WASM module and default images in
// v<release>/ (built by build-wasm.sh); versions.json lists the releases that
// were built. The page loads one release at a time: the one in the
// ?version=<release> URL parameter, else the one picked earlier in this
// browser tab, else the default, which is the newest release built that is
// not a pre-release. The pick is kept per tab (sessionStorage) so that a new
// visit starts at the default.
import { initProvisioning } from "./provision.js";

let init, CaliptraEmulator, McuEmulator, fwPkHashes, csrHmacKey;
let RELEASES = { default: "2.1", releases: ["2.1"] };
let RELEASE = null;
let ASSETS = ""; // "v<release>/"
const RELEASE_STORAGE_KEY = "caliptra-wasm.release";

function compareReleases(a, b) {
  const pa = a.split(".").map(Number), pb = b.split(".").map(Number);
  return pa[0] - pb[0] || pa[1] - pb[1];
}

function storedRelease() {
  try { return sessionStorage.getItem(RELEASE_STORAGE_KEY); } catch (e) { return null; }
}

async function loadRelease() {
  try {
    const r = await fetch("versions.json", { cache: "no-cache" });
    if (r.ok) RELEASES = await r.json();
  } catch (e) {
    console.warn("Failed to load versions.json:", e);
  }
  const requested = new URLSearchParams(location.search).get("version") || storedRelease();
  RELEASE = RELEASES.releases.includes(requested) ? requested : RELEASES.default;
  ASSETS = `v${RELEASE}/`;
  const mod = await import(`./${ASSETS}caliptra_wasm_demo.js`);
  ({ default: init, CaliptraEmulator, McuEmulator } = mod);
  fwPkHashes = mod.fw_pk_hashes; // vendor/owner PK hashes of a FW bundle
  csrHmacKey = mod.csr_hmac_key; // key of the IDevID CSR envelope's tag (2.x)
}

// DOM elements
const emuModeSelect = document.getElementById("emu-mode");
const romFileInput = document.getElementById("rom-file");
const romInfo = document.getElementById("rom-info");
const fwFileInput = document.getElementById("fw-file");
const fwInfo = document.getElementById("fw-info");
const socManifestFileInput = document.getElementById("soc-manifest-file");
const socManifestInfo = document.getElementById("soc-manifest-info");
const mcuFwFileInput = document.getElementById("mcu-fw-file");
const mcuFwInfo = document.getElementById("mcu-fw-info");
const mcuRomFileInput = document.getElementById("mcu-rom-file");
const mcuRomInfo = document.getElementById("mcu-rom-info");
const mcuRomRow = document.getElementById("mcu-rom-row");
const vendorPkInput = document.getElementById("vendor-pk");
const ownerPkInput = document.getElementById("owner-pk");
const lifecycleSelect = document.getElementById("lifecycle");
const subsystemModeInput = document.getElementById("subsystem-mode");
const ocpLockInput = document.getElementById("ocp-lock");
const debugIntentInput = document.getElementById("debug-intent");
const provisioningInput = document.getElementById("provisioning-mode");
const btnRun = document.getElementById("btn-run");
const btnStop = document.getElementById("btn-stop");
const btnReset = document.getElementById("btn-reset");
const statusEl = document.getElementById("status");
const statsEl = document.getElementById("stats");
const uartOutput = document.getElementById("uart-output");
const logOutput = document.getElementById("log-output");
const mboxCmdSelect = document.getElementById("mbox-cmd");
const btnMboxSend = document.getElementById("btn-mbox-send");
const mboxResponse = document.getElementById("mbox-response");
const mboxParams = document.getElementById("mbox-params");
const mboxShaAlgo = document.getElementById("mbox-sha-algo");
const mboxShaInput = document.getElementById("mbox-sha-input");
const mboxPayload = document.getElementById("mbox-payload");
const mboxFormFields = document.getElementById("mbox-form-fields");
const mboxRawInput = document.getElementById("mbox-raw-input");
const fuseRegisters = document.getElementById("fuse-registers");
const otpPanel = document.getElementById("otp-panel");
const otpMemory = document.getElementById("otp-memory");
const btnRefreshOtp = document.getElementById("btn-refresh-otp");
const otpLogPanel = document.getElementById("otp-log-panel");
const otpLogEnable = document.getElementById("otp-log-enable");
const otpLogOutput = document.getElementById("otp-log-output");
const errorDecoder = document.getElementById("error-decoder");
const keyvaultDisplay = document.getElementById("keyvault-display");

await loadRelease();

// Release selector: enable the releases that were built, select the loaded
// one, and reload the page to switch.
const releaseSelect = document.getElementById("caliptra-version");
for (const opt of releaseSelect.options) {
  const built = RELEASES.releases.includes(opt.value);
  opt.disabled = !built;
  const prerelease = (RELEASES.prereleases || []).includes(opt.value);
  opt.textContent = !built ? `${opt.value} (coming soon)` : prerelease ? `${opt.value} (pre-release)` : opt.value;
  opt.selected = opt.value === RELEASE;
}
releaseSelect.addEventListener("change", () => {
  try { sessionStorage.setItem(RELEASE_STORAGE_KEY, releaseSelect.value); } catch (e) {}
  const url = new URL(location.href);
  url.searchParams.set("version", releaseSelect.value);
  location.assign(url);
});

// Features the loaded release supports (from its build-info.json).
let releaseFeatures = { ocp_lock: true, subsystem: true, release_firmware: false };

// Hide what a release without a subsystem (1.x) cannot use: MCU mode, the
// subsystem options, the SoC manifest / MCU firmware and the 2.x-only fuses.
function applyReleaseFeatures() {
  const sub = releaseFeatures.subsystem;
  const mcuOption = emuModeSelect.querySelector('option[value="mcu"]');
  mcuOption.disabled = !sub;
  mcuOption.textContent = sub ? "Caliptra + MCU (subsystem)" : "Caliptra + MCU (subsystem; 2.x only)";
  if (!sub) {
    emuModeSelect.value = "caliptra";
    subsystemModeInput.checked = false;
    ocpLockInput.checked = false;
  }
  for (const el of document.querySelectorAll("[data-subsystem-only]")) el.hidden = !sub;
  if (!sub) {
    emuModeSelect.closest(".field").querySelector(".hint").textContent =
      `Caliptra ${RELEASE} has no subsystem, so only the Caliptra core runs.`;
  }
  if (releaseFeatures.release_firmware) {
    document.getElementById("caliptra-version-hint").textContent =
      `Caliptra ${RELEASE} hardware, core only. Pick the ROM and firmware releases under Images. Switching reloads the page.`;
    document.getElementById("images-note").textContent =
      "The ROM and firmware are official caliptra-sw releases, downloaded from GitHub and checked " +
      "against the hashes in caliptra-sw's README. Choose a file to use your own image instead.";
  }
  updateModeVisibility();
}

// Error code tables, by the firmware that reports the code ("caliptra" or
// "mcu"). The two use some of the same numbers for different errors.
let ERROR_CODES = {};
fetch(`${ASSETS}error-codes.json`).then(r => r.json()).then(j => { ERROR_CODES = j; }).catch(e => {
  console.warn("Failed to load error-codes.json:", e);
});

// Show which Caliptra release (and exact upstream revisions) this build runs.
// build-info.json is generated by build-wasm.sh (1.x) or
// tools/src/build_default_assets.rs (2.x). Older builds have no *_repo field.
const UPSTREAM_REPOS = {
  caliptra_sw_rev: ["caliptra-sw", "caliptra_sw_repo", "https://github.com/chipsalliance/caliptra-sw"],
  caliptra_mcu_sw_rev: ["caliptra-mcu-sw", "caliptra_mcu_sw_repo", "https://github.com/chipsalliance/caliptra-mcu-sw"],
};
const buildInfoReady = fetch(`${ASSETS}build-info.json`).then(r => r.json()).then(info => {
  if (info.features) {
    releaseFeatures = { ...releaseFeatures, ...info.features };
    applyReleaseFeatures();
  }
  if (info.caliptra_release) {
    document.getElementById("caliptra-release-badge").textContent = `Caliptra ${info.caliptra_release}`;
    document.title = `Caliptra ${info.caliptra_release} Emulator`;
  }
  const el = document.getElementById("build-info");
  const parts = [];
  if (info.hardware) parts.push(document.createTextNode(`${info.hardware} hardware`));
  if (info.rom_version) parts.push(document.createTextNode(`ROM ${info.rom_version}`));
  if (info.fmc_version) parts.push(document.createTextNode(`FMC ${info.fmc_version}`));
  if (info.runtime_version) parts.push(document.createTextNode(`RT ${info.runtime_version}`));
  for (const [key, [name, repoKey, defaultRepo]] of Object.entries(UPSTREAM_REPOS)) {
    const rev = info[key];
    if (!rev || !/^[0-9a-f]{7,40}$/.test(rev)) continue;
    const repo = /^https:\/\/github\.com\/[\w.-]+\/[\w.-]+$/.test(info[repoKey] || "") ? info[repoKey] : defaultRepo;
    const a = document.createElement("a");
    a.href = `${repo}/commit/${rev}`;
    a.target = "_blank";
    a.rel = "noopener";
    a.textContent = `${name}@${rev.slice(0, 8)}`;
    parts.push(a);
  }
  parts.forEach((node, i) => {
    if (i > 0) el.appendChild(document.createTextNode(" · "));
    el.appendChild(node);
  });
}).catch(e => {
  console.warn("Failed to load build-info.json:", e);
});

// `source` is "caliptra" or "mcu"; `hex` is "0x" and 8 digits.
function lookupError(source, hex) {
  return ERROR_CODES[source]?.[hex.toLowerCase()] || null;
}

function formatErrorEntry(source, label, val) {
  if (!val || val === "0x00000000" || val === 0) return null;
  const hexStr = typeof val === "number"
    ? "0x" + (val >>> 0).toString(16).padStart(8, "0")
    : val;
  const info = lookupError(source, hexStr);
  if (info) {
    return `${label}: ${hexStr}\n  ${info.name}\n  ${info.desc}`;
  }
  return `${label}: ${hexStr}\n  (unknown error code)`;
}

// Display error decoder panel (called whenever errors might have changed).
function updateErrorDecoder() {
  if (!emulator) {
    errorDecoder.hidden = true;
    return;
  }
  let regsJson;
  try {
    regsJson = emulator.get_error_registers();
  } catch (e) {
    errorDecoder.hidden = true;
    return;
  }
  let regs;
  try {
    regs = JSON.parse(regsJson);
  } catch (e) {
    errorDecoder.hidden = true;
    return;
  }

  const sections = [];

  // Caliptra core
  const cptraEntries = [];
  const e1 = formatErrorEntry("caliptra", "Caliptra fw_error_fatal", regs.cptra_fw_error_fatal);
  if (e1) cptraEntries.push(e1);
  const e2 = formatErrorEntry("caliptra", "Caliptra fw_error_non_fatal", regs.cptra_fw_error_non_fatal);
  if (e2) cptraEntries.push(e2);
  if (regs.cptra_fw_extended_error_info) {
    const ext = regs.cptra_fw_extended_error_info;
    const nonZero = ext.some(v => v !== "0x00000000");
    if (nonZero) {
      cptraEntries.push("Caliptra extended_error_info:\n  " + ext.join(", "));
    }
  }
  if (cptraEntries.length > 0) {
    sections.push("=== CALIPTRA CORE ===\n" + cptraEntries.join("\n\n"));
  }

  // MCI (subsystem mode only)
  if (regs.mci_fw_error_fatal !== undefined) {
    const mciEntries = [];
    const m1 = formatErrorEntry("mcu", "MCI fw_error_fatal", regs.mci_fw_error_fatal);
    if (m1) mciEntries.push(m1);
    const m2 = formatErrorEntry("mcu", "MCI fw_error_non_fatal", regs.mci_fw_error_non_fatal);
    if (m2) mciEntries.push(m2);
    if (regs.mci_fw_extended_error_info) {
      const ext = regs.mci_fw_extended_error_info;
      const nonZero = ext.some(v => v !== "0x00000000");
      if (nonZero) {
        mciEntries.push("MCI extended_error_info:\n  " + ext.join(", "));
      }
    }
    if (mciEntries.length > 0) {
      sections.push("=== MCU / MCI ===\n" + mciEntries.join("\n\n"));
    }
  }

  // Errors the Caliptra ROM printed (parse "Fatal Error: 0xXXXXXXXX" patterns)
  const uartText = uartOutput.textContent || "";
  const fatalRe = /Fatal Error:\s*(0x[0-9a-fA-F]{1,8})/g;
  const seen = new Set();
  let match;
  const uartEntries = [];
  while ((match = fatalRe.exec(uartText)) !== null) {
    const hex = "0x" + parseInt(match[1], 16).toString(16).padStart(8, "0").toLowerCase();
    if (seen.has(hex)) continue;
    seen.add(hex);
    const info = lookupError("caliptra", hex);
    if (info) {
      uartEntries.push(`UART Fatal: ${hex}\n  ${info.name}\n  ${info.desc}`);
    } else {
      uartEntries.push(`UART Fatal: ${hex}\n  (unknown error code)`);
    }
  }
  if (uartEntries.length > 0) {
    sections.push("=== UART DETECTED ===\n" + uartEntries.join("\n\n"));
  }

  if (sections.length === 0) {
    errorDecoder.hidden = true;
    errorDecoder.textContent = "";
  } else {
    errorDecoder.hidden = false;
    errorDecoder.textContent = "Firmware error registers\n\n" + sections.join("\n\n");
  }
}

// Fuse Configuration form fields
const fusePqcKeyType = document.getElementById("fuse-pqc-key-type");
const fuseEccRevocation = document.getElementById("fuse-ecc-revocation");
const fuseLmsRevocation = document.getElementById("fuse-lms-revocation");
const fuseMldsaRevocation = document.getElementById("fuse-mldsa-revocation");
const antiRollbackDisable = document.getElementById("anti-rollback-disable");
const socSteppingId = document.getElementById("soc-stepping-id");
const socManifestMaxSvn = document.getElementById("soc-manifest-max-svn");
const socManifestSvn = document.getElementById("soc-manifest-svn");
const fwSvn = document.getElementById("fw-svn");
const idevidCertAttr = document.getElementById("idevid-cert-attr");
const idevidManufHsmId = document.getElementById("idevid-manuf-hsm-id");
const prodDbgPksFields = document.getElementById("prod-dbg-pks-fields");

// Render 8 prod_debug_unlock_pks input rows
const prodDbgPkInputs = [];
for (let i = 0; i < 8; i++) {
  const row = document.createElement("div");
  row.className = "field";
  const label = document.createElement("label");
  label.textContent = `Level ${i + 1}`;
  label.title = `prod_debug_unlock_pks_${i}`;
  label.htmlFor = `prod-dbg-pk-${i}`;
  const input = document.createElement("input");
  input.type = "text";
  input.id = `prod-dbg-pk-${i}`;
  input.placeholder = "All zeros";
  input.spellcheck = false;
  input.autocomplete = "off";
  prodDbgPksFields.appendChild(row);
  row.appendChild(label);
  row.appendChild(input);
  prodDbgPkInputs.push(input);
}

function parseInt32Maybe(s) {
  s = s.trim();
  if (!s) return null;
  const lower = s.toLowerCase();
  const v = lower.startsWith("0x") ? parseInt(lower.slice(2), 16) : parseInt(s, 10);
  return Number.isFinite(v) ? v : null;
}

function parseU32Array4(s) {
  s = s.trim();
  if (!s) return null;
  const parts = s.split(/[\s,]+/).filter(p => p.length > 0);
  if (parts.length !== 4) return null;
  const out = parts.map(parseInt32Maybe);
  if (out.some(v => v === null)) return null;
  return out;
}

function buildFuseConfigJson() {
  const cfg = {};
  if (fusePqcKeyType.value !== "") {
    const v = parseInt(fusePqcKeyType.value, 10);
    if (Number.isFinite(v)) cfg.fuse_pqc_key_type = v;
  }
  const ecc = parseInt32Maybe(fuseEccRevocation.value);
  if (ecc !== null) cfg.fuse_ecc_revocation = ecc;
  const lms = parseInt32Maybe(fuseLmsRevocation.value);
  if (lms !== null) cfg.fuse_lms_revocation = lms;
  const mldsa = parseInt32Maybe(fuseMldsaRevocation.value);
  if (mldsa !== null) cfg.fuse_mldsa_revocation = mldsa;
  if (antiRollbackDisable.checked) cfg.anti_rollback_disable = true;
  const steppingId = parseInt32Maybe(socSteppingId.value);
  if (steppingId !== null) cfg.soc_stepping_id = steppingId;
  const maxSvn = parseInt32Maybe(socManifestMaxSvn.value);
  if (maxSvn !== null) cfg.soc_manifest_max_svn = maxSvn;
  const socSvn = parseU32Array4(socManifestSvn.value);
  if (socSvn) cfg.soc_manifest_svn = socSvn;
  const fwSvnArr = parseU32Array4(fwSvn.value);
  if (fwSvnArr) cfg.fw_svn = fwSvnArr;
  const certAttr = idevidCertAttr.value.trim();
  if (certAttr) cfg.idevid_cert_attr = certAttr;
  const hsmId = idevidManufHsmId.value.trim();
  if (hsmId) cfg.idevid_manuf_hsm_id = hsmId;

  const pks = prodDbgPkInputs.map(i => i.value.trim()).filter(v => v.length > 0);
  if (pks.length > 0) {
    // Pad to 8 entries with all-zeros if user didn't fill all
    const all = prodDbgPkInputs.map(i => i.value.trim() || "00".repeat(48));
    cfg.prod_debug_unlock_pks = all;
  }

  return Object.keys(cfg).length === 0 ? "" : JSON.stringify(cfg);
}

function resetFuseFields() {
  fusePqcKeyType.value = "";
  fuseEccRevocation.value = "";
  fuseLmsRevocation.value = "";
  fuseMldsaRevocation.value = "";
  antiRollbackDisable.checked = false;
  socSteppingId.value = "";
  socManifestMaxSvn.value = "";
  socManifestSvn.value = "";
  fwSvn.value = "";
  idevidCertAttr.value = "";
  idevidManufHsmId.value = "";
  for (const inp of prodDbgPkInputs) inp.value = "";
}
window.resetFuseFields = resetFuseFields;

function getInputMode() {
  const r = document.querySelector('input[name="mbox-input-mode"]:checked');
  return r ? r.value : "form";
}

function updateInputSection(cmdKey, mode) {
  const fields = fieldsFor(cmdKey);
  const hasFields = fields.length > 0;

  if (mode === "form") {
    mboxRawInput.style.display = "none";
    mboxFormFields.style.display = "block";
    renderFormFields(fields);
  } else {
    mboxFormFields.style.display = "none";
    mboxRawInput.style.display = "block";
    const cmd = COMMAND_INFO[cmdKey];
    if (hasFields || (cmd && cmd.hasInput)) {
      mboxPayload.placeholder = "Payload bytes after the checksum, e.g. 01020304";
      mboxPayload.disabled = false;
    } else {
      mboxPayload.placeholder = "This command takes no payload";
      mboxPayload.disabled = true;
    }
    mboxPayload.value = "";
  }
}

function renderFormFields(fields) {
  mboxFormFields.innerHTML = "";
  if (fields.length === 0) {
    const msg = document.createElement("p");
    msg.className = "note";
    msg.textContent = "This command has no parameters.";
    mboxFormFields.appendChild(msg);
    return;
  }
  for (const field of fields) {
    if (field.type === "pad") continue; // alignment padding, sent as zeros
    const row = document.createElement("div");
    row.className = "field";

    const label = document.createElement("label");
    label.textContent = field.desc || field.name;
    label.title = `${field.name} (${field.type}${field.size ? ", " + field.size + " bytes" : ""})`;
    row.appendChild(label);

    let input;
    if (field.type === "u32") {
      input = document.createElement("input");
      input.type = "number";
      input.value = String(field.default ?? 0);
      input.min = "0";
      input.max = "4294967295";
      input.dataset.fieldName = field.name;
      input.dataset.fieldType = "u32";
    } else if (field.type === "enum") {
      input = document.createElement("select");
      for (const opt of field.options) {
        const o = document.createElement("option");
        o.value = opt.value;
        o.textContent = opt.label;
        input.appendChild(o);
      }
      input.dataset.fieldName = field.name;
      input.dataset.fieldType = "enum";
    } else if (field.type === "hex") {
      const placeholder = "00".repeat(Math.min(field.size, 8)) + (field.size > 8 ? "\u2026" : "");
      if (field.size > 32) {
        input = document.createElement("textarea");
        input.rows = Math.min(3, Math.ceil(field.size / 32));
        input.placeholder = placeholder;
      } else {
        input = document.createElement("input");
        input.type = "text";
        input.placeholder = placeholder;
      }
      if (field.default) input.value = field.default;
      input.spellcheck = false;
      input.dataset.fieldName = field.name;
      input.dataset.fieldType = "hex";
      input.dataset.fieldSize = field.size;
    }

    row.appendChild(input);
    mboxFormFields.appendChild(row);
  }
}

function serializeFormFields(cmdKey) {
  const fields = fieldsFor(cmdKey);
  if (fields.length === 0) return new Uint8Array(0);

  const parts = [];
  for (const field of fields) {
    if (field.type === "pad") {
      parts.push(new Uint8Array(field.size));
      continue;
    }
    const el = mboxFormFields.querySelector(`[data-field-name="${field.name}"]`);
    if (!el) throw new Error(`Form field not found: ${field.name}`);

    if (field.type === "u32") {
      const val = (parseInt(el.value) || 0) >>> 0;
      const buf = new Uint8Array(4);
      writeU32LE(buf, 0, val);
      parts.push(buf);
    } else if (field.type === "enum") {
      const val = (parseInt(el.value) || 0) >>> 0;
      const buf = new Uint8Array(4);
      writeU32LE(buf, 0, val);
      parts.push(buf);
    } else if (field.type === "hex") {
      const hexStr = (el.value || "").trim();
      const bytes = hexStr.length > 0 ? parseHexPayload(hexStr) : new Uint8Array(0);
      const buf = new Uint8Array(field.size);
      buf.set(bytes.slice(0, field.size));
      parts.push(buf);
    }
  }
  const totalLen = parts.reduce((s, p) => s + p.length, 0);
  const result = new Uint8Array(totalLen);
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
}

// Show/hide Caliptra-only vs MCU fields based on emulator mode
function updateModeVisibility() {
  const isMcu = emuModeSelect.value === "mcu";
  // MCU ROM row is only relevant in MCU mode
  mcuRomRow.hidden = !isMcu;
  // Caliptra-only options hidden in MCU mode (MCU handles these internally)
  document.getElementById("caliptra-only-options").hidden = isMcu;
  subsystemModeInput.closest(".check").hidden = isMcu || !releaseFeatures.subsystem;
  document.getElementById("soc-manifest-row").hidden = !releaseFeatures.subsystem;
  document.getElementById("mcu-fw-row").hidden = !releaseFeatures.subsystem;
  ocpLockInput.closest(".check").hidden = isMcu || !releaseFeatures.ocp_lock;
  // The MCU emulator cannot hand over the IDevID CSR at boot.
  provisioningInput.closest(".check").hidden = isMcu;
  // OTP panels only visible in MCU mode
  otpPanel.hidden = !isMcu;
  otpLogPanel.hidden = !isMcu;
}
emuModeSelect.addEventListener("change", updateModeVisibility);
updateModeVisibility();

// The IDevID CSR is requested in manufacturing, so select that lifecycle
// along with it (it can be changed back; the flag works in any lifecycle).
provisioningInput.addEventListener("change", () => {
  if (provisioningInput.checked && lifecycleSelect.value === "production") {
    lifecycleSelect.value = "manufacturing";
  }
});

// Show/hide fields based on selected command and input mode
mboxCmdSelect.addEventListener("change", () => {
  const val = mboxCmdSelect.value;
  if (val === "CM_SHA_HASH") {
    mboxParams.style.display = "block";
    mboxRawInput.style.display = "none";
    mboxFormFields.style.display = "none";
  } else {
    mboxParams.style.display = "none";
    updateInputSection(val, getInputMode());
  }
});

document.querySelectorAll('input[name="mbox-input-mode"]').forEach(radio => {
  radio.addEventListener("change", () => {
    const val = mboxCmdSelect.value;
    if (val === "CM_SHA_HASH") return;
    updateInputSection(val, radio.value);
  });
});

// State
let emulator = null;
let provisioning = null; // the Provisioning section's controller (provision.js)
let running = false;
let animFrameId = null;
let defaultRom = null;
let customRom = null;
let defaultFw = null;
let customFw = null;
let customSocManifest = null;
let defaultSocManifest = null;
let defaultMcuFw = null;
let defaultMcuRom = null;
let defaultMcuRuntime = null;
let customMcuFw = null;
let customMcuRom = null;
let startTime = 0;
let mcuExitReported = false;

// Each animation frame steps the emulator in batches until this much time
// has passed, so the emulator runs as fast as the browser allows while the
// page still redraws and takes input about 30 times a second.
const FRAME_BUDGET_MS = 30;
const STEPS_PER_BATCH = 10_000;

// ROM / firmware release pickers (releases with a firmware.json, i.e. 1.x).
const romReleaseSelect = document.getElementById("rom-release");
const fwReleaseSelect = document.getElementById("fw-release");
let releaseFirmware = null; // firmware.json

function releaseLink(entry) {
  const a = document.createElement("a");
  a.href = entry.url;
  a.target = "_blank";
  a.rel = "noopener";
  a.textContent = entry.tag;
  return a;
}

async function pickRelease(kind, id) {
  const entry = releaseFirmware[kind].find((e) => e.id === id);
  const r = await fetch(`${ASSETS}${entry.file}`);
  if (!r.ok) throw new Error(`${entry.file}: HTTP ${r.status}`);
  const bytes = new Uint8Array(await r.arrayBuffer());
  const info = document.getElementById(kind === "roms" ? "rom-release-info" : "fw-release-info");
  info.replaceChildren(
    document.createTextNode(`${kind === "roms" ? "ROM" : "Runtime"} ${entry.version} from `),
    releaseLink(entry),
    document.createTextNode(` (${(bytes.length / 1024).toFixed(0)} KB). Hash verified at build time.` +
      (entry.rtl && !entry.rtl.includes(RELEASE)
        ? ` caliptra-sw lists it for ${entry.rtl.join("/")} hardware, not ${RELEASE}.`
        : "")),
  );
  if (kind === "roms") {
    defaultRom = bytes;
    romInfo.textContent = `Using ROM release ${entry.version}`;
  } else {
    defaultFw = bytes;
    fwInfo.textContent = `Using firmware release ${entry.version}`;
    autoFillPkHashes(bytes);
    runtimeCommandList = entry.mailbox_commands && !customFw ? byName(entry.mailbox_commands) : null;
    if (Object.keys(releaseCommandLists).length) annotateMailboxCommands();
  }
}

// Returns true if this release offers ROM / firmware release pickers.
async function setupReleasePickers() {
  let r;
  try {
    r = await fetch(`${ASSETS}firmware.json`);
  } catch (e) {
    return false;
  }
  if (!r.ok) return false;
  releaseFirmware = await r.json();
  for (const [select, kind, def, label] of [
    [romReleaseSelect, "roms", releaseFirmware.default_rom, "ROM"],
    [fwReleaseSelect, "firmware", releaseFirmware.default_firmware, "Runtime"],
  ]) {
    select.replaceChildren(...releaseFirmware[kind].slice().reverse().map((e) => {
      const o = document.createElement("option");
      o.value = e.id;
      // caliptra-sw's README lists the hardware (RTL) releases each binary
      // is known to work with; note when that is not the loaded hardware.
      const rtlNote = e.rtl && !e.rtl.includes(RELEASE) ? `, for ${e.rtl.join("/")} hardware` : "";
      o.textContent = `${e.id} (${label} ${e.version}${rtlNote})`;
      o.selected = e.id === def;
      return o;
    }));
    select.addEventListener("change", () => {
      pickRelease(kind, select.value).catch((err) => setStatus(`Failed to load ${label}: ${err}`, "exited"));
    });
    select.closest(".field").hidden = false;
    await pickRelease(kind, def);
  }
  return true;
}

// Fill the PK hash fields from a firmware bundle (1.x), unless the user has
// typed their own values since the last fill.
let autoPk = { vendor: "", owner: "" };
function autoFillPkHashes(fw) {
  if (!fw || !fwPkHashes) return;
  const json = fwPkHashes(fw);
  if (!json) return;
  const h = JSON.parse(json);
  if (vendorPkInput.value === "" || vendorPkInput.value === autoPk.vendor) vendorPkInput.value = h.vendor_pk_hash;
  if (ownerPkInput.value === "" || ownerPkInput.value === autoPk.owner) ownerPkInput.value = h.owner_pk_hash;
  autoPk = { vendor: h.vendor_pk_hash, owner: h.owner_pk_hash };
}

// Initialize WASM module and load defaults
async function startup() {
  try {
    await init();
    setStatus("Loading default images…", "");

    // Load default ROM, FW, and hash defaults in parallel
    const [romResp, fwResp, defaultsResp, socManifestResp, mcuFwResp, mcuRomResp, mcuRuntimeResp] = await Promise.allSettled([
      fetch(`${ASSETS}default-rom.bin`),
      fetch(`${ASSETS}default-fw.bin`),
      fetch(`${ASSETS}defaults.json`),
      fetch(`${ASSETS}default-soc-manifest.bin`),
      fetch(`${ASSETS}default-mcu-fw.bin`),
      fetch(`${ASSETS}default-mcu-rom.bin`),
      fetch(`${ASSETS}default-mcu-runtime.bin`),
    ]);

    if (romResp.status === "fulfilled" && romResp.value.ok) {
      defaultRom = new Uint8Array(await romResp.value.arrayBuffer());
      romInfo.textContent = `Default ROM (${(defaultRom.length / 1024).toFixed(0)} KB)`;
    } else {
      romInfo.textContent = "No default ROM. Choose a ROM file.";
    }

    if (fwResp.status === "fulfilled" && fwResp.value.ok) {
      defaultFw = new Uint8Array(await fwResp.value.arrayBuffer());
      fwInfo.textContent = `Default firmware (${(defaultFw.length / 1024).toFixed(0)} KB)`;
    } else {
      fwInfo.textContent = "Optional. No default firmware is available.";
    }

    if (defaultsResp.status === "fulfilled" && defaultsResp.value.ok) {
      const defaults = await defaultsResp.value.json();
      if (defaults.vendor_pk_hash) {
        vendorPkInput.value = defaults.vendor_pk_hash;
      }
      if (defaults.owner_pk_hash && defaults.owner_pk_hash !== "0".repeat(96)) {
        ownerPkInput.value = defaults.owner_pk_hash;
      }
    }

    // Releases whose ROM and firmware are official downloads (1.x) offer
    // ROM / firmware release pickers, and take the PK hashes from the bundle.
    await buildInfoReady;
    if (releaseFeatures.release_firmware && (await setupReleasePickers())) {
      autoFillPkHashes(defaultFw);
    }

    if (socManifestResp.status === "fulfilled" && socManifestResp.value.ok) {
      defaultSocManifest = new Uint8Array(await socManifestResp.value.arrayBuffer());
    }

    if (mcuFwResp.status === "fulfilled" && mcuFwResp.value.ok) {
      defaultMcuFw = new Uint8Array(await mcuFwResp.value.arrayBuffer());
    }

    if (mcuRomResp.status === "fulfilled" && mcuRomResp.value.ok) {
      defaultMcuRom = new Uint8Array(await mcuRomResp.value.arrayBuffer());
      mcuRomInfo.textContent = `Default MCU ROM (${(defaultMcuRom.length / 1024).toFixed(0)} KB)`;
    } else {
      mcuRomInfo.textContent = "No default MCU ROM. Choose one to use subsystem mode.";
    }

    if (mcuRuntimeResp.status === "fulfilled" && mcuRuntimeResp.value.ok) {
      defaultMcuRuntime = new Uint8Array(await mcuRuntimeResp.value.arrayBuffer());
      mcuFwInfo.textContent = `Default MCU runtime (${(defaultMcuRuntime.length / 1024).toFixed(0)} KB)`;
    }

    setStatus("Ready", "");
    btnRun.disabled = false;
    btnReset.disabled = false;
  } catch (err) {
    setStatus(`Failed to load WebAssembly: ${err}`, "exited");
    console.error("WASM init error:", err);
  }
}

// Handle custom ROM file upload
romFileInput.addEventListener("change", (e) => {
  const file = e.target.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => {
    customRom = new Uint8Array(reader.result);
    romInfo.textContent = `${file.name} (${(customRom.length / 1024).toFixed(0)} KB)`;
  };
  reader.readAsArrayBuffer(file);
});

// Handle custom FW file upload
fwFileInput.addEventListener("change", (e) => {
  const file = e.target.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => {
    customFw = new Uint8Array(reader.result);
    fwInfo.textContent = `${file.name} (${(customFw.length / 1024).toFixed(0)} KB)`;
    if (releaseFeatures.release_firmware) {
      autoFillPkHashes(customFw);
      // Unknown runtime: offer every command the release defines.
      runtimeCommandList = null;
      annotateMailboxCommands();
    }
  };
  reader.readAsArrayBuffer(file);
});

// Handle SoC manifest file upload
socManifestFileInput.addEventListener("change", (e) => {
  const file = e.target.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => {
    customSocManifest = new Uint8Array(reader.result);
    socManifestInfo.textContent = `${file.name} (${(customSocManifest.length / 1024).toFixed(0)} KB)`;
  };
  reader.readAsArrayBuffer(file);
});

// Handle MCU firmware file upload
mcuFwFileInput.addEventListener("change", (e) => {
  const file = e.target.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => {
    customMcuFw = new Uint8Array(reader.result);
    mcuFwInfo.textContent = `${file.name} (${customMcuFw.length} bytes)`;
  };
  reader.readAsArrayBuffer(file);
});

// Handle MCU ROM file upload
mcuRomFileInput.addEventListener("change", (e) => {
  const file = e.target.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => {
    customMcuRom = new Uint8Array(reader.result);
    mcuRomInfo.textContent = `${file.name} (${(customMcuRom.length / 1024).toFixed(1)} KB)`;
  };
  reader.readAsArrayBuffer(file);
});

// Get the ROM/FW to use (custom upload takes priority)
function getRom() {
  return customRom || defaultRom;
}
function getFw() {
  return customFw || defaultFw || null;
}
function getSocManifest() {
  return customSocManifest || defaultSocManifest || null;
}
function getMcuFw() {
  return customMcuFw || defaultMcuRuntime || defaultMcuFw || null;
}
function getMcuRom() {
  return customMcuRom || defaultMcuRom || null;
}

// Create emulator instance
function createEmulator() {
  const rom = getRom();
  if (!rom) {
    setStatus("No Caliptra ROM. Choose a ROM file.", "stopped");
    return false;
  }

  const mode = emuModeSelect.value;

  try {
    // Free previous emulator if any
    if (emulator) {
      emulator.free();
      emulator = null;
    }
    mcuExitReported = false;

    if (mode === "mcu") {
      // MCU + Caliptra mode
      const mcuRom = getMcuRom();
      if (!mcuRom) {
        setStatus("No MCU ROM. Choose an MCU ROM file.", "stopped");
        return false;
      }
      const fw = getFw();
      const socManifest = getSocManifest();
      const mcuFw = getMcuFw();

      const fusesJson = buildFuseConfigJson();

      emulator = new McuEmulator(
        rom,
        fw || new Uint8Array(0),
        socManifest || new Uint8Array(0),
        mcuRom,
        mcuFw || new Uint8Array(0),
        debugIntentInput.checked,
        fusesJson
      );

      uartOutput.textContent = "";
      logOutput.textContent = "";
    } else {
      // Caliptra-only mode
      const vendorPk = vendorPkInput.value.trim();
      const ownerPk = ownerPkInput.value.trim();
      const fw = getFw();
      const socManifest = getSocManifest();
      const mcuFw = getMcuFw();
      const lifecycle = lifecycleSelect.value;
      const subsystemMode = subsystemModeInput.checked;
      const ocpLock = releaseFeatures.ocp_lock && ocpLockInput.checked;

      const fusesJson = buildFuseConfigJson();

      emulator = new CaliptraEmulator(
        rom,
        vendorPk,
        ownerPk,
        fw,
        socManifest,
        lifecycle,
        subsystemMode,
        ocpLock,
        mcuFw,
        debugIntentInput.checked,
        fusesJson,
        provisioningInput.checked
      );

      // Caliptra boots while the emulator is created: the ROM runs, and with
      // firmware the boot carries on until the runtime is loaded. Show what
      // that printed now, so the ROM's output (the IDevID CSR hand-over
      // included) can be read, and so the first step afterwards does not
      // appear to have produced it. A failed boot's output is shown too.
      uartOutput.textContent = "";
      logOutput.textContent = "";
      appendConsole(uartOutput, emulator.get_uart_output());
      appendConsole(uartOutput, emulator.boot_error());
      appendConsole(logOutput, emulator.get_log());
    }

    statsEl.textContent = "";
    btnMboxSend.disabled = false;
    updateFuseDisplay();
    if (emuModeSelect.value === "mcu") {
      renderOtpMemory();
      // OTP logging defaults ON in McuEmulator; sync with checkbox state
      emulator.set_otp_logging(otpLogEnable.checked);
    }
    updateErrorDecoder();
    updateKeyvaultDisplay();
    setStepButtonsDisabled(false);
    provisioning?.emulatorCreated();
    return true;
  } catch (err) {
    setStatus(`Failed to start the emulator: ${err}`, "exited");
    console.error("Emulator creation error:", err);
    return false;
  }
}

// Run loop using requestAnimationFrame
let fuseUpdateCounter = 0;

function runLoop() {
  if (!running || !emulator) return;

  const isMcu = emuModeSelect.value === "mcu";

  // The core emulator's step returns false once the firmware has exited.
  let stillRunning = true;
  const deadline = performance.now() + FRAME_BUDGET_MS;
  do {
    if (isMcu) {
      emulator.step(STEPS_PER_BATCH);
    } else {
      stillRunning = emulator.step(STEPS_PER_BATCH);
    }
  } while (stillRunning && performance.now() < deadline);

  // Collect output
  appendConsole(uartOutput, emulator.get_uart_output());
  appendConsole(logOutput, emulator.get_log());

  // Update fuse registers periodically (every ~30 frames)
  fuseUpdateCounter++;
  if (fuseUpdateCounter >= 30) {
    fuseUpdateCounter = 0;
    updateFuseDisplay();
    updateErrorDecoder();
    updateKeyvaultDisplay();
    if (isMcu) updateOtpLog();
  }

  // Update stats
  const steps = Number(emulator.total_steps());
  const elapsed = (performance.now() - startTime) / 1000;
  const mhz = (steps / elapsed / 1_000_000).toFixed(2);
  statsEl.textContent = `${steps.toLocaleString()} cycles · ${elapsed.toFixed(1)} s · ${mhz} MHz`;

  // The MCU asks the emulator to exit on a fatal ROM/runtime error. It is
  // halted from then on, so stop the run loop and say why instead of
  // silently spinning Caliptra. Run continues stepping Caliptra alone.
  if (isMcu && !mcuExitReported) {
    const exitStatus = emulator.mcu_exit_status();
    if (exitStatus !== undefined) {
      mcuExitReported = true;
      running = false;
      const hex = "0x" + (exitStatus >>> 0).toString(16).padStart(8, "0");
      const info = lookupError("mcu", hex);
      setStatus(
        `MCU halted: exit status ${hex}${info ? ` (${info.name})` : ""}`,
        "exited"
      );
      btnRun.disabled = false;
      btnStop.disabled = true;
      setStepButtonsDisabled(false);
      updateFuseDisplay();
      updateErrorDecoder();
      updateKeyvaultDisplay();
      updateOtpLog();
      return;
    }
  }

  if (!isMcu && !stillRunning) {
    running = false;
    const passed = emulator.passed();
    setStatus(
      passed ? "Exited: passed" : "Exited: failed",
      passed ? "passed" : "exited"
    );
    btnRun.disabled = true;
    btnStop.disabled = true;
    setStepButtonsDisabled(true);
    updateFuseDisplay();
    updateErrorDecoder();
    updateKeyvaultDisplay();
    return;
  }

  animFrameId = requestAnimationFrame(runLoop);
}

// Button handlers
const startPaused = document.getElementById("start-paused");

btnRun.addEventListener("click", () => {
  if (running) return;

  if (!emulator) {
    if (!createEmulator()) return;
  }

  // If "Start paused" is checked, create the emulator (already done above) but
  // don't begin the run loop. Disable the input controls (Run was clicked) but
  // leave step buttons enabled and let user step through manually.
  if (startPaused.checked) {
    emuModeSelect.disabled = true;
    romReleaseSelect.disabled = true;
    fwReleaseSelect.disabled = true;
    romFileInput.disabled = true;
    fwFileInput.disabled = true;
    socManifestFileInput.disabled = true;
    mcuFwFileInput.disabled = true;
    mcuRomFileInput.disabled = true;
    vendorPkInput.disabled = true;
    ownerPkInput.disabled = true;
    lifecycleSelect.disabled = true;
    subsystemModeInput.disabled = true;
    ocpLockInput.disabled = true;
    debugIntentInput.disabled = true;
    provisioningInput.disabled = true;
    setStatus("Paused after boot", "stopped");
    btnRun.disabled = false;
    btnStop.disabled = true;
    setStepButtonsDisabled(false);
    return;
  }

  running = true;
  startTime = performance.now();
  setStatus("Running", "running");
  btnRun.disabled = true;
  btnStop.disabled = false;
  setStepButtonsDisabled(true);
  emuModeSelect.disabled = true;
  romReleaseSelect.disabled = true;
  fwReleaseSelect.disabled = true;
  romFileInput.disabled = true;
  fwFileInput.disabled = true;
  socManifestFileInput.disabled = true;
  mcuFwFileInput.disabled = true;
  mcuRomFileInput.disabled = true;
  vendorPkInput.disabled = true;
  ownerPkInput.disabled = true;
  lifecycleSelect.disabled = true;
  subsystemModeInput.disabled = true;
  ocpLockInput.disabled = true;
  debugIntentInput.disabled = true;
  provisioningInput.disabled = true;

  animFrameId = requestAnimationFrame(runLoop);
});

btnStop.addEventListener("click", () => {
  running = false;
  if (animFrameId) {
    cancelAnimationFrame(animFrameId);
    animFrameId = null;
  }
  setStatus("Paused", "stopped");
  btnRun.disabled = false;
  btnStop.disabled = true;
  // Enable manual stepping while paused
  setStepButtonsDisabled(false);
});

// Manual step buttons (active when emulator exists and run loop is not running).
const stepButtons = document.querySelectorAll(".step-btn");
function setStepButtonsDisabled(disabled) {
  for (const b of stepButtons) b.disabled = disabled;
}

function manualStep(n) {
  if (!emulator || running) return;
  const isMcu = emuModeSelect.value === "mcu";
  let exited = false;
  // Step in chunks of up to 50k so the browser stays responsive on the larger counts.
  const CHUNK = 50_000;
  let remaining = n;
  while (remaining > 0) {
    const take = Math.min(remaining, CHUNK);
    if (isMcu) {
      emulator.step(take);
    } else {
      const stillRunning = emulator.step(take);
      if (!stillRunning) {
        exited = true;
        break;
      }
    }
    remaining -= take;
  }
  // Drain output and refresh displays
  appendConsole(uartOutput, emulator.get_uart_output());
  appendConsole(logOutput, emulator.get_log());
  if (isMcu) updateOtpLog();
  updateFuseDisplay();
  updateErrorDecoder();
  // Stats
  const steps = Number(emulator.total_steps());
  statsEl.textContent = `${steps.toLocaleString()} cycles · stepping manually`;
  if (!isMcu && exited) {
    const passed = emulator.passed();
    setStatus(
      passed ? "Exited: passed" : "Exited: failed",
      passed ? "passed" : "exited"
    );
    btnRun.disabled = true;
    setStepButtonsDisabled(true);
  }
}

for (const btn of stepButtons) {
  btn.addEventListener("click", () => {
    const n = parseInt(btn.dataset.step, 10);
    manualStep(n);
  });
}

btnReset.addEventListener("click", () => {
  running = false;
  if (animFrameId) {
    cancelAnimationFrame(animFrameId);
    animFrameId = null;
  }
  if (emulator) {
    emulator.free();
    emulator = null;
  }
  uartOutput.textContent = "";
  logOutput.textContent = "";
  mboxResponse.textContent = "";
  statsEl.textContent = "";
  fuseRegisters.textContent = "Start the emulator to read the fuse registers.";
  otpMemory.textContent = "Start the emulator in subsystem mode to see OTP memory.";
  otpLogOutput.textContent = "";
  otpLogEnable.checked = true;
  errorDecoder.hidden = true;
  errorDecoder.textContent = "";
  keyvaultDisplay.textContent = "Start the emulator to see the key vault.";
  setStatus("Ready", "");
  btnRun.disabled = false;
  btnStop.disabled = true;
  setStepButtonsDisabled(true);
  btnMboxSend.disabled = true;
  emuModeSelect.disabled = false;
  romReleaseSelect.disabled = false;
  fwReleaseSelect.disabled = false;
  romFileInput.disabled = false;
  fwFileInput.disabled = false;
  socManifestFileInput.disabled = false;
  mcuFwFileInput.disabled = false;
  mcuRomFileInput.disabled = false;
  vendorPkInput.disabled = false;
  ownerPkInput.disabled = false;
  lifecycleSelect.disabled = false;
  subsystemModeInput.disabled = false;
  ocpLockInput.disabled = false;
  debugIntentInput.disabled = false;
  provisioningInput.disabled = false;
  provisioning?.emulatorReset();
});

// Appends text to a console panel. The panel follows new output only while
// it is scrolled to the end, so scrolling back to read something holds it
// there instead of being pulled down by the next line.
function appendConsole(el, text) {
  if (!text) return;
  const following = el.scrollHeight - el.scrollTop - el.clientHeight < 24;
  el.append(text);
  if (following) el.scrollTop = el.scrollHeight;
}

function setStatus(text, className) {
  statusEl.textContent = text;
  statusEl.className = "status" + (className ? " " + className : "");
}

// --- Fuse Register Display ---

function updateFuseDisplay() {
  if (!emulator) return;
  try {
    const json = emulator.get_fuse_registers();
    const regs = JSON.parse(json);
    let text = "";
    for (const [name, val] of Object.entries(regs)) {
      text += `${name}: ${val}\n`;
    }
    fuseRegisters.textContent = text || "(no fuse registers)";
  } catch (e) {
    fuseRegisters.textContent = "Could not read the fuse registers: " + e;
  }
}

// --- KeyVault Display ---

// KV_CONTROL bitfield layout:
//   bit 0: WRITE_LOCK, bit 1: USE_LOCK, bit 2: CLEAR
//   bits 9-16: USAGE (8 bits), bits 17-20: LAST_DWORD (4 bits)
function decodeKeyControl(ctrlHex) {
  const v = parseInt(ctrlHex, 16) >>> 0;
  const writeLock = (v >> 0) & 1;
  const useLock = (v >> 1) & 1;
  const clear = (v >> 2) & 1;
  const usage = (v >> 9) & 0xff;
  const lastDword = (v >> 17) & 0xf;
  // Key usage (destination) bits; 1.x has SHA where 2.x has the ML-DSA seed,
  // and no AES.
  const usageNames = RELEASE.startsWith("1.")
    ? ["hmac_key", "hmac_data", "sha_data", "ecc_priv_key", "ecc_key_gen_seed", "ecc_data", "rsvd", "rsvd"]
    : ["hmac_key", "hmac_data", "mldsa_seed", "ecc_priv_key", "ecc_key_gen_seed", "ecc_data", "aes_key", "rsvd"];
  const usageList = [];
  for (let i = 0; i < 8; i++) {
    if (usage & (1 << i)) usageList.push(usageNames[i]);
  }
  const flags = [];
  if (writeLock) flags.push("WRITE_LOCK");
  if (useLock) flags.push("USE_LOCK");
  if (clear) flags.push("CLEAR");
  return {
    writeLock, useLock, clear, usage, lastDword,
    flagsStr: flags.length > 0 ? flags.join("|") : "-",
    usageStr: usageList.length > 0 ? usageList.join(",") : "-",
  };
}

function isAllZero(hex) {
  return /^0+$/.test(hex);
}

function formatKeyHex(hex, lastDword) {
  // Show only the active portion (lastDword+1 dwords = 4*(lastDword+1) bytes).
  // 0xf last_dword in reset state means full 64 bytes; otherwise active region.
  const activeBytes = (lastDword + 1) * 4;
  const active = hex.slice(0, activeBytes * 2);
  const inactive = hex.slice(activeBytes * 2);
  // Group into 8-byte chunks for readability
  const groupHex = s => s.match(/.{1,16}/g)?.join(" ") || "";
  if (inactive.length === 0) return groupHex(active);
  return groupHex(active) + (inactive.length > 0 ? " │ " + groupHex(inactive) : "");
}

function updateKeyvaultDisplay() {
  if (!emulator) return;
  let snap;
  try {
    snap = JSON.parse(emulator.get_keyvault());
  } catch (e) {
    keyvaultDisplay.textContent = "Could not read the key vault: " + e;
    return;
  }
  // 2.x has 24 keys of 64 bytes; 1.x has 32 keys of 48 bytes.
  const keyCount = snap.keys.length;
  const keyBytes = keyCount ? snap.keys[0].length / 2 : 0;
  let text = `=== KEYS (${keyCount} × ${keyBytes} bytes) ===\n`;
  for (let i = 0; i < keyCount; i++) {
    const ctrl = decodeKeyControl(snap.key_control[i]);
    const keyHex = snap.keys[i];
    const empty = isAllZero(keyHex);
    const tag = empty ? "(empty)" : formatKeyHex(keyHex, ctrl.lastDword);
    text += `Key ${String(i).padStart(2)}: [ctrl=${snap.key_control[i]} flags=${ctrl.flagsStr} usage=${ctrl.usageStr} last_dword=${ctrl.lastDword}]\n`;
    text += `         ${tag}\n`;
  }
  text += "\n=== PCRs (32 × 48 bytes) ===\n";
  for (let i = 0; i < 32; i++) {
    const ctrl = snap.pcr_control[i];
    const ctrlV = parseInt(ctrl, 16) >>> 0;
    const flags = [];
    if (ctrlV & 1) flags.push("LOCK");
    if (ctrlV & 2) flags.push("CLEAR");
    const flagsStr = flags.length > 0 ? flags.join("|") : "-";
    const pcrHex = snap.pcrs[i];
    const empty = isAllZero(pcrHex);
    const groupHex = s => s.match(/.{1,16}/g)?.join(" ") || "";
    text += `PCR ${String(i).padStart(2)}: [ctrl=${ctrl} ${flagsStr}] ${empty ? "(empty)" : groupHex(pcrHex)}\n`;
  }
  keyvaultDisplay.textContent = text;
}

// --- OTP Memory Viewer ---

const OTP_PARTITIONS = [
  { name: "SW_TEST_UNLOCK",            offset: 0x000, size: 0x048 },
  { name: "SECRET_MANUF",              offset: 0x048, size: 0x050 },
  { name: "SECRET_PROD_0",             offset: 0x098, size: 0x018 },
  { name: "SECRET_PROD_1",             offset: 0x0b0, size: 0x018 },
  { name: "SECRET_PROD_2",             offset: 0x0c8, size: 0x018 },
  { name: "SECRET_PROD_3",             offset: 0x0e0, size: 0x018 },
  { name: "SW_MANUF",                  offset: 0x0f8, size: 0x208 },
  { name: "SECRET_LC_TRANSITION",      offset: 0x300, size: 0x0b8 },
  { name: "SVN",                       offset: 0x3b8, size: 0x028 },
  { name: "VENDOR_TEST",               offset: 0x3e0, size: 0x040 },
  { name: "VENDOR_HASHES_MANUF",       offset: 0x420, size: 0x040 },
  { name: "VENDOR_HASHES_PROD",        offset: 0x460, size: 0x360 },
  { name: "VENDOR_REVOCATIONS_PROD",   offset: 0x7c0, size: 0x0d8 },
  { name: "VENDOR_SECRET_PROD",        offset: 0x898, size: 0x210 },
  { name: "VENDOR_NON_SECRET_PROD",    offset: 0xaa8, size: 0x208 },
  { name: "CPTRA_SS_LOCK_HEK_PROD_0", offset: 0xcb0, size: 0x030 },
  { name: "CPTRA_SS_LOCK_HEK_PROD_1", offset: 0xce0, size: 0x030 },
  { name: "CPTRA_SS_LOCK_HEK_PROD_2", offset: 0xd10, size: 0x030 },
  { name: "CPTRA_SS_LOCK_HEK_PROD_3", offset: 0xd40, size: 0x030 },
  { name: "CPTRA_SS_LOCK_HEK_PROD_4", offset: 0xd70, size: 0x030 },
  { name: "CPTRA_SS_LOCK_HEK_PROD_5", offset: 0xda0, size: 0x030 },
  { name: "CPTRA_SS_LOCK_HEK_PROD_6", offset: 0xdd0, size: 0x030 },
  { name: "CPTRA_SS_LOCK_HEK_PROD_7", offset: 0xe00, size: 0x030 },
  { name: "LIFE_CYCLE",                offset: 0xe30, size: 0x058 },
];

function getPartitionForOffset(offset) {
  for (const p of OTP_PARTITIONS) {
    if (offset >= p.offset && offset < p.offset + p.size) return p.name;
  }
  return null;
}

function renderOtpMemory() {
  if (!emulator || emuModeSelect.value !== "mcu") return;
  try {
    const bytes = emulator.get_otp_memory();
    let text = "";
    let currentPartition = null;
    for (let i = 0; i < bytes.length; i += 16) {
      const part = getPartitionForOffset(i);
      if (part !== currentPartition) {
        currentPartition = part;
        if (i > 0) text += "\n";
        text += `=== ${part || "UNKNOWN"} (0x${i.toString(16).padStart(4, "0")}) ===\n`;
      }
      let hex = "";
      let ascii = "";
      for (let j = 0; j < 16 && i + j < bytes.length; j++) {
        const b = bytes[i + j];
        hex += b.toString(16).padStart(2, "0") + " ";
        ascii += (b >= 0x20 && b < 0x7f) ? String.fromCharCode(b) : ".";
      }
      text += `0x${i.toString(16).padStart(4, "0")}: ${hex.padEnd(48)}  ${ascii}\n`;
    }
    otpMemory.textContent = text || "(empty OTP)";
  } catch (e) {
    otpMemory.textContent = "Could not read OTP memory: " + e;
  }
}

btnRefreshOtp.addEventListener("click", renderOtpMemory);

// --- OTP DAI Log ---

otpLogEnable.addEventListener("change", () => {
  const enabled = otpLogEnable.checked;
  if (emulator && emuModeSelect.value === "mcu") {
    emulator.set_otp_logging(enabled);
  }
});

function updateOtpLog() {
  if (!emulator || !otpLogEnable.checked) return;
  try {
    const log = emulator.get_otp_log();
    if (log) {
      appendConsole(otpLogOutput, log + "\n");
    }
  } catch (e) { /* ignore */ }
}

// --- Mailbox command definitions ---

// --- Command registry: every mailbox command ---

const COMMAND_INFO = {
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
  // Firmware
  ACTIVATE_FIRMWARE:             { id: 0x41435446, hasInput: true },
  FIRMWARE_LOAD:                 { id: 0x46574C44, hasInput: true },
  FIRMWARE_VERIFY:               { id: 0x46575652, hasInput: false },
  // Auth Manifest
  SET_AUTH_MANIFEST:             { id: 0x41544D4E, hasInput: true },
  VERIFY_AUTH_MANIFEST:          { id: 0x4154564D, hasInput: true },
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
  CM_DELETE:                     { id: 0x434D444C, hasInput: true },
  CM_CLEAR:                      { id: 0x434D434C, hasInput: false },
  CM_SHA:                        { id: 0x434D5348, hasInput: true },
  CM_SHA_INIT:                   { id: 0x434D5349, hasInput: true },
  CM_SHA_UPDATE:                 { id: 0x434D5355, hasInput: true },
  CM_SHA_FINAL:                  { id: 0x434D5346, hasInput: true },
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
  CM_ECDH_GENERATE:              { id: 0x434D4547, hasInput: true },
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
};

// --- Field schemas for structured form input ---
// Request layouts that differ on Caliptra 1.x (runtime 1.3) from the 2.x
// command of the same name.
const COMMAND_FIELDS_1X = {
  MLDSA87_SIGNATURE_VERIFY: [
    {name: "pub_key", type: "hex", size: 2592, desc: "ML-DSA-87 public key"},
    {name: "signature", type: "hex", size: 4627, desc: "ML-DSA-87 signature"},
    {name: "_pad", type: "pad", size: 1},
  ],
  SIGN_WITH_EXPORTED_MLDSA: [
    {name: "exported_cdi_handle", type: "hex", size: 32, desc: "Exported CDI handle"},
    {name: "sign_mode", type: "u32", desc: "Sign mode"},
    {name: "message_size", type: "u32", desc: "Message size"},
    {name: "message", type: "hex", size: 1024, desc: "Message"},
  ],
  INVOKE_DPE_MLDSA87: [
    {name: "data_size", type: "u32", desc: "DPE command data size"},
    {name: "data", type: "hex", size: 512, desc: "DPE command data"},
  ],
  CERTIFY_KEY_EXTENDED_MLDSA87: [
    {name: "flags", type: "u32", desc: "CertifyKeyExtendedFlags"},
    {name: "certify_key_req", type: "hex", size: 72, desc: "Inner CertifyKey request data"},
  ],
};

function fieldsFor(cmdKey) {
  return (RELEASE.startsWith("1.") && COMMAND_FIELDS_1X[cmdKey]) || COMMAND_FIELDS[cmdKey] || [];
}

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
  FIRMWARE_VERIFY: [],
  CM_STATUS: [],
  CM_CLEAR: [],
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

  // Complex commands — use raw hex
  FIRMWARE_LOAD: [],
  RI_DOWNLOAD_FIRMWARE: [],
  RI_DOWNLOAD_ENCRYPTED_FIRMWARE: [],
  OCP_LOCK_INITIALIZE_MEK_SECRET: [],
  OCP_LOCK_MIX_MPK: [],
  OCP_LOCK_DERIVE_MEK: [],
  OCP_LOCK_GENERATE_MPK: [],
  OCP_LOCK_REWRAP_MPK: [],
  OCP_LOCK_ENABLE_MPK: [],
  OCP_LOCK_TEST_ACCESS_KEY: [],
  OCP_LOCK_UNLOAD_MEK: [],
  OCP_LOCK_LOAD_MEK: [],

  // --- Commands with fields ---

  ACTIVATE_FIRMWARE: [
    {name: "fw_id_count", type: "u32", desc: "Number of FW IDs"},
    {name: "fw_ids", type: "hex", size: 128, desc: "FW ID array (u32[32])"},
    {name: "mcu_fw_image_size", type: "u32", desc: "MCU FW image size"},
  ],

  GET_IDEV_ECC384_CERT: [
    {name: "tbs_size", type: "u32", desc: "TBS data size"},
    {name: "signature_r", type: "hex", size: 48, desc: "ECDSA signature R"},
    {name: "signature_s", type: "hex", size: 48, desc: "ECDSA signature S"},
    {name: "tbs", type: "hex", size: 512, desc: "TBS certificate data"},
  ],

  GET_IDEV_MLDSA87_CERT: [
    {name: "tbs_size", type: "u32", desc: "TBS data size"},
    {name: "signature", type: "hex", size: 4628, desc: "MLDSA87 signature"},
    {name: "tbs", type: "hex", size: 512, desc: "TBS certificate data"},
  ],

  POPULATE_IDEV_ECC384_CERT: [
    {name: "cert_size", type: "u32", desc: "Certificate size"},
    {name: "cert", type: "hex", size: 1024, desc: "Certificate data"},
  ],

  POPULATE_IDEV_MLDSA87_CERT: [
    {name: "cert_size", type: "u32", desc: "Certificate size"},
    {name: "cert", type: "hex", size: 1024, desc: "Certificate data"},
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
    {name: "flags", type: "u32", desc: "Flags"},
    {name: "axi_addr_lo", type: "u32", desc: "AXI response address (low)"},
    {name: "axi_addr_hi", type: "u32", desc: "AXI response address (high)"},
    {name: "data_size", type: "u32", desc: "DPE command data size"},
    {name: "data", type: "hex", size: 512, desc: "DPE command data"},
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
    {name: "flags", type: "u32", desc: "Flags"},
    {name: "source", type: "u32", desc: "Image source"},
    {name: "image_size", type: "u32", desc: "Image size in bytes"},
  ],

  GET_IMAGE_INFO: [
    {name: "fw_id", type: "hex", size: 4, desc: "Firmware ID"},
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
    {name: "token", type: "hex", size: 32, desc: "Unlock token (32 bytes)"},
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
    {name: "flags", type: "u32", desc: "CertifyKeyExtendedFlags"},
    {name: "axi_addr_lo", type: "u32", desc: "AXI response address (low)"},
    {name: "axi_addr_hi", type: "u32", desc: "AXI response address (high)"},
    {name: "certify_key_req", type: "hex", size: 72, desc: "Inner CertifyKey request data"},
  ],

  PRODUCTION_AUTH_DEBUG_UNLOCK_REQ: [
    {name: "length", type: "u32", desc: "Length (in DWORDs)"},
    {name: "unlock_level", type: "u32", desc: "Debug unlock level (1-8)"},
  ],

  PRODUCTION_AUTH_DEBUG_UNLOCK_TOKEN: [
    {name: "token_size", type: "u32", desc: "Token size"},
    {name: "token", type: "hex", size: 4096, desc: "Token data"},
  ],

  SET_AUTH_MANIFEST: [
    {name: "manifest_size", type: "u32", desc: "Manifest size"},
    {name: "manifest", type: "hex", size: 16384, desc: "Auth manifest data"},
  ],

  VERIFY_AUTH_MANIFEST: [
    {name: "manifest_size", type: "u32", desc: "Manifest size"},
    {name: "manifest", type: "hex", size: 16384, desc: "Auth manifest data"},
  ],

  SIGN_WITH_EXPORTED_ECDSA: [
    {name: "exported_cdi_handle", type: "hex", size: 64, desc: "Exported CDI handle"},
    {name: "tbs", type: "hex", size: 48, desc: "TBS digest"},
  ],

  SIGN_WITH_EXPORTED_MLDSA: [
    {name: "exported_cdi_handle", type: "hex", size: 64, desc: "Exported CDI handle"},
    {name: "tbs", type: "hex", size: 48, desc: "TBS digest"},
  ],

  REVOKE_EXPORTED_CDI_HANDLE: [
    {name: "exported_cdi_handle", type: "hex", size: 64, desc: "Exported CDI handle"},
  ],

  // --- Crypto Manager (CM) commands ---

  CM_IMPORT: [
    {name: "key_usage", type: "u32", desc: "Key usage flags"},
    {name: "input_size", type: "u32", desc: "Input size"},
    {name: "input", type: "hex", size: 128, desc: "Key data"},
  ],

  CM_DELETE: [
    {name: "cmk", type: "hex", size: 128, desc: "CM Key handle"},
  ],

  CM_SHA_INIT: [
    {name: "hash_algorithm", type: "enum", desc: "Hash algorithm", options: [{value: 1, label: "SHA-384"}, {value: 2, label: "SHA-512"}]},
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
    {name: "hash_algorithm", type: "enum", desc: "Hash algorithm", options: [{value: 1, label: "SHA-384"}, {value: 2, label: "SHA-512"}]},
    {name: "input_size", type: "u32", desc: "Input data size"},
    {name: "input", type: "hex", size: 262132, desc: "Input data"},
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
    {name: "mode", type: "enum", desc: "AES mode", options: [{value: 0, label: "ECB"}, {value: 1, label: "CBC"}, {value: 2, label: "CTR"}]},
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
    {name: "mode", type: "enum", desc: "AES mode", options: [{value: 0, label: "ECB"}, {value: 1, label: "CBC"}, {value: 2, label: "CTR"}]},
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

  CM_ECDH_GENERATE: [
    {name: "key_usage", type: "u32", desc: "Key usage flags"},
  ],

  CM_ECDH_FINISH: [
    {name: "context", type: "hex", size: 76, desc: "ECDH context"},
    {name: "key_usage", type: "u32", desc: "Key usage flags"},
    {name: "incoming_exchange_data", type: "hex", size: 96, desc: "Incoming ECDH exchange data"},
  ],

  CM_HMAC: [
    {name: "cmk", type: "hex", size: 128, desc: "CM Key handle"},
    {name: "hash_algorithm", type: "enum", desc: "Hash algorithm", options: [{value: 1, label: "SHA-384"}, {value: 2, label: "SHA-512"}]},
    {name: "data_size", type: "u32", desc: "Data size"},
    {name: "data", type: "hex", size: 4096, desc: "Data to HMAC"},
  ],

  CM_HMAC_KDF_COUNTER: [
    {name: "kin", type: "hex", size: 128, desc: "Input key (CM Key handle)"},
    {name: "hash_algorithm", type: "enum", desc: "Hash algorithm", options: [{value: 1, label: "SHA-384"}, {value: 2, label: "SHA-512"}]},
    {name: "key_usage", type: "u32", desc: "Output key usage"},
    {name: "key_size", type: "u32", desc: "Output key size"},
    {name: "label_size", type: "u32", desc: "Label size"},
    {name: "label", type: "hex", size: 4096, desc: "KDF label"},
  ],

  CM_HKDF_EXTRACT: [
    {name: "hash_algorithm", type: "enum", desc: "Hash algorithm", options: [{value: 1, label: "SHA-384"}, {value: 2, label: "SHA-512"}]},
    {name: "salt", type: "hex", size: 128, desc: "Salt (CM Key handle)"},
    {name: "ikm", type: "hex", size: 128, desc: "Input keying material (CM Key handle)"},
  ],

  CM_HKDF_EXPAND: [
    {name: "prk", type: "hex", size: 128, desc: "PRK (CM Key handle)"},
    {name: "hash_algorithm", type: "enum", desc: "Hash algorithm", options: [{value: 1, label: "SHA-384"}, {value: 2, label: "SHA-512"}]},
    {name: "key_usage", type: "u32", desc: "Output key usage"},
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
    {name: "key_type", type: "u32", desc: "Key type"},
    {name: "info", type: "hex", size: 32, desc: "Derivation info"},
  ],

  CM_MLKEM_KEY_GEN: [
    {name: "cmk", type: "hex", size: 128, desc: "CM Key handle (seed)"},
  ],

  CM_MLKEM_ENCAPSULATE: [
    {name: "key_usage", type: "u32", desc: "Key usage flags"},
    {name: "encaps_key", type: "hex", size: 1568, desc: "Encapsulation key"},
  ],

  CM_MLKEM_DECAPSULATE: [
    {name: "key_usage", type: "u32", desc: "Key usage flags"},
    {name: "cmk", type: "hex", size: 128, desc: "CM Key handle"},
    {name: "ciphertext", type: "hex", size: 1568, desc: "Ciphertext"},
  ],

  // --- OCP Lock commands ---

  OCP_LOCK_REPORT_HEK_METADATA: [
    {name: "reserved0", type: "u32", desc: "Reserved"},
    {name: "total_slots", type: "u32", desc: "Total slots (u16) + Active slots (u16)"},
    {name: "seed_state", type: "u32", desc: "Seed state (u16) + padding (u16)"},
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
    {name: "cmd_timeout", type: "u32", desc: "Command timeout"},
  ],
};

// Caliptra checksum: 0 - (SUM(cmd LE bytes) + SUM(payload after checksum field))
function calcChecksum(cmdId, payloadAfterChecksum) {
  let sum = 0;
  // Add command ID bytes (little-endian)
  for (let i = 0; i < 4; i++) {
    sum = (sum + ((cmdId >>> (i * 8)) & 0xff)) >>> 0;
  }
  // Add payload bytes after the checksum field
  for (const b of payloadAfterChecksum) {
    sum = (sum + b) >>> 0;
  }
  return (0x100000000 - sum) >>> 0;
}

function makeHeaderOnlyRequest(cmdId) {
  // MailboxReqHeader is just a 4-byte checksum; no payload after it
  const buf = new Uint8Array(4);
  const chksum = calcChecksum(cmdId, new Uint8Array(0));
  buf[0] = chksum & 0xff;
  buf[1] = (chksum >>> 8) & 0xff;
  buf[2] = (chksum >>> 16) & 0xff;
  buf[3] = (chksum >>> 24) & 0xff;
  return buf;
}

function writeU32LE(buf, offset, value) {
  buf[offset] = value & 0xff;
  buf[offset + 1] = (value >>> 8) & 0xff;
  buf[offset + 2] = (value >>> 16) & 0xff;
  buf[offset + 3] = (value >>> 24) & 0xff;
}

function makeChecksummedRequest(cmdId, payloadAfterChecksum) {
  const buf = new Uint8Array(4 + payloadAfterChecksum.length);
  buf.set(payloadAfterChecksum, 4);
  const chksum = calcChecksum(cmdId, payloadAfterChecksum);
  writeU32LE(buf, 0, chksum);
  return buf;
}

// --- CM SHA constants ---
const CM_SHA_CONTEXT_SIZE = 200;
const CM_SHA_MAX_INPUT = 4096;
const CMD_CM_SHA_INIT   = 0x434D5349;
const CMD_CM_SHA_UPDATE = 0x434D5355;
const CMD_CM_SHA_FINAL  = 0x434D5346;

// Build a CM_SHA_INIT request: [chksum:4][hash_algorithm:4][input_size:4][input:N]
function makeCmShaInitReq(hashAlgo, inputBytes) {
  const payload = new Uint8Array(4 + 4 + inputBytes.length);
  writeU32LE(payload, 0, hashAlgo);
  writeU32LE(payload, 4, inputBytes.length);
  payload.set(inputBytes, 8);
  return makeChecksummedRequest(CMD_CM_SHA_INIT, payload);
}

// Build a CM_SHA_UPDATE request: [chksum:4][context:200][input_size:4][input:N]
function makeCmShaUpdateReq(context, inputBytes) {
  const payload = new Uint8Array(CM_SHA_CONTEXT_SIZE + 4 + inputBytes.length);
  payload.set(context, 0);
  writeU32LE(payload, CM_SHA_CONTEXT_SIZE, inputBytes.length);
  payload.set(inputBytes, CM_SHA_CONTEXT_SIZE + 4);
  return makeChecksummedRequest(CMD_CM_SHA_UPDATE, payload);
}

// Build a CM_SHA_FINAL request: [chksum:4][context:200][input_size:4][input:N]
function makeCmShaFinalReq(context, inputBytes) {
  const payload = new Uint8Array(CM_SHA_CONTEXT_SIZE + 4 + inputBytes.length);
  payload.set(context, 0);
  writeU32LE(payload, CM_SHA_CONTEXT_SIZE, inputBytes.length);
  payload.set(inputBytes, CM_SHA_CONTEXT_SIZE + 4);
  return makeChecksummedRequest(CMD_CM_SHA_FINAL, payload);
}

// Execute CM SHA INIT→(UPDATE)*→FINAL and return formatted result
function executeCmShaHash(emu) {
  const hashAlgo = parseInt(mboxShaAlgo.value);
  const algoName = hashAlgo === 1 ? "SHA-384" : "SHA-512";
  const digestLen = hashAlgo === 1 ? 48 : 64;
  const inputText = mboxShaInput.value;
  const inputBytes = new TextEncoder().encode(inputText);

  let s = `CM SHA Hash (${algoName})\n`;
  s += `  Input: "${inputText}" (${inputBytes.length} bytes)\n\n`;

  // Split input into chunks of CM_SHA_MAX_INPUT
  const chunks = [];
  for (let i = 0; i < inputBytes.length; i += CM_SHA_MAX_INPUT) {
    chunks.push(inputBytes.slice(i, i + CM_SHA_MAX_INPUT));
  }

  // INIT with first chunk (or empty if no data)
  const firstChunk = chunks.length > 0 ? chunks[0] : new Uint8Array(0);
  s += `  → CM_SHA_INIT (${firstChunk.length} bytes)...\n`;
  const initReq = makeCmShaInitReq(hashAlgo, firstChunk);
  s += formatRawRequest(initReq);
  const initResp = emu.mailbox_execute(CMD_CM_SHA_INIT, initReq);
  if (initResp == null || initResp.length < 8 + CM_SHA_CONTEXT_SIZE) {
    s += `  ✗ INIT failed (got ${initResp ? initResp.length : 0} bytes)\n`;
    if (initResp) s += formatRawResponse(new Uint8Array(initResp));
    return s;
  }
  const initBuf = new Uint8Array(initResp);
  s += formatRawResponse(initBuf);
  const initFips = readU32LE(initBuf, 4);
  if (initFips !== 0) {
    s += `  ✗ INIT fips_status: ${initFips}\n`;
    return s;
  }
  let context = initBuf.slice(8, 8 + CM_SHA_CONTEXT_SIZE);
  s += `  ✓ INIT OK\n\n`;

  // UPDATE with middle chunks
  for (let i = 1; i < chunks.length - 1; i++) {
    s += `  → CM_SHA_UPDATE chunk ${i} (${chunks[i].length} bytes)...\n`;
    const updateReq = makeCmShaUpdateReq(context, chunks[i]);
    s += formatRawRequest(updateReq);
    const updateResp = emu.mailbox_execute(CMD_CM_SHA_UPDATE, updateReq);
    if (updateResp == null || updateResp.length < 8 + CM_SHA_CONTEXT_SIZE) {
      s += `  ✗ UPDATE failed\n`;
      if (updateResp) s += formatRawResponse(new Uint8Array(updateResp));
      return s;
    }
    const updateBuf = new Uint8Array(updateResp);
    s += formatRawResponse(updateBuf);
    context = updateBuf.slice(8, 8 + CM_SHA_CONTEXT_SIZE);
    s += `  ✓ UPDATE OK\n\n`;
  }

  // FINAL with last chunk (or empty if only one chunk was used in INIT)
  const lastChunk = chunks.length > 1 ? chunks[chunks.length - 1] : new Uint8Array(0);
  s += `  → CM_SHA_FINAL (${lastChunk.length} bytes)...\n`;
  const finalReq = makeCmShaFinalReq(context, lastChunk);
  s += formatRawRequest(finalReq);
  const finalResp = emu.mailbox_execute(CMD_CM_SHA_FINAL, finalReq);
  if (finalResp == null || finalResp.length < 12) {
    s += `  ✗ FINAL failed (got ${finalResp ? finalResp.length : 0} bytes)\n`;
    if (finalResp) s += formatRawResponse(new Uint8Array(finalResp));
    return s;
  }
  const finalBuf = new Uint8Array(finalResp);
  s += formatRawResponse(finalBuf);
  const finalFips = readU32LE(finalBuf, 4);
  if (finalFips !== 0) {
    s += `  ✗ FINAL fips_status: ${finalFips}\n`;
    return s;
  }
  // Response: [chksum:4][fips_status:4][data_len:4][hash:...]
  const dataLen = readU32LE(finalBuf, 8);
  const hash = finalBuf.slice(12, 12 + Math.min(dataLen, digestLen));
  s += `  ✓ FINAL OK\n\n`;
  s += `  ${algoName} digest (${hash.length} bytes):\n`;
  s += `  ${hexBytes(hash, 0, hash.length)}\n`;

  return s;
}

function readU32LE(buf, offset) {
  return (
    buf[offset] |
    (buf[offset + 1] << 8) |
    (buf[offset + 2] << 16) |
    (buf[offset + 3] << 24)
  ) >>> 0;
}

function hexBytes(buf, offset, len) {
  return Array.from(buf.slice(offset, offset + len))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function hexU32BE(words, offset, count) {
  let s = "";
  for (let i = 0; i < count; i++) {
    s += words[i + offset].toString(16).padStart(8, "0");
  }
  return s;
}

function readU32LEArray(buf, offset, count) {
  const result = [];
  for (let i = 0; i < count; i++) {
    result.push(readU32LE(buf, offset + i * 4));
  }
  return result;
}

function formatRespHeader(buf) {
  const chksum = readU32LE(buf, 0);
  const fipsStatus = readU32LE(buf, 4);
  return `  chksum:      0x${chksum.toString(16).padStart(8, "0")}\n` +
         `  fips_status: ${fipsStatus === 0 ? "APPROVED (0)" : fipsStatus}\n`;
}

function formatFwInfoResp(buf) {
  if (buf.length < 8) return "Error: response too short";
  let s = "FwInfoResp:\n" + formatRespHeader(buf);
  if (buf.length < 196) {
    s += `  (truncated — got ${buf.length} bytes, expected ≥196)\n`;
    s += `  raw: ${hexBytes(buf, 8, buf.length - 8)}\n`;
    return s;
  }
  let off = 8;
  s += `  pl0_pauser:              ${readU32LE(buf, off)}\n`; off += 4;
  s += `  fw_svn:                  ${readU32LE(buf, off)}\n`; off += 4;
  s += `  min_fw_svn:              ${readU32LE(buf, off)}\n`; off += 4;
  s += `  cold_boot_fw_svn:        ${readU32LE(buf, off)}\n`; off += 4;
  s += `  attestation_disabled:    ${readU32LE(buf, off)}\n`; off += 4;
  s += `  rom_revision:            ${hexBytes(buf, off, 20)}\n`; off += 20;
  s += `  fmc_revision:            ${hexBytes(buf, off, 20)}\n`; off += 20;
  s += `  runtime_revision:        ${hexBytes(buf, off, 20)}\n`; off += 20;
  const romDigest = readU32LEArray(buf, off, 8); off += 32;
  s += `  rom_sha256_digest:       ${hexU32BE(romDigest, 0, 8)}\n`;
  const fmcDigest = readU32LEArray(buf, off, 12); off += 48;
  s += `  fmc_sha384_digest:       ${hexU32BE(fmcDigest, 0, 12)}\n`;
  const rtDigest = readU32LEArray(buf, off, 12); off += 48;
  s += `  runtime_sha384_digest:   ${hexU32BE(rtDigest, 0, 12)}\n`;
  const ownerPk = readU32LEArray(buf, off, 12); off += 48;
  s += `  owner_pub_key_hash:      ${hexU32BE(ownerPk, 0, 12)}\n`;
  const authmanDigest = readU32LEArray(buf, off, 12); off += 48;
  s += `  authman_sha384_digest:   ${hexU32BE(authmanDigest, 0, 12)}\n`;
  s += `  most_recent_fw_error:    0x${readU32LE(buf, off).toString(16).padStart(8, "0")}\n`;
  return s;
}

function formatFipsVersionResp(buf) {
  if (buf.length < 8) return "Error: response too short";
  let s = "FipsVersionResp:\n" + formatRespHeader(buf);
  if (buf.length < 32) {
    s += `  (truncated — got ${buf.length} bytes)\n`;
    return s;
  }
  let off = 8;
  s += `  mode:     ${readU32LE(buf, off)}\n`; off += 4;
  const rev0 = readU32LE(buf, off); off += 4;
  const rev1 = readU32LE(buf, off); off += 4;
  const rev2 = readU32LE(buf, off); off += 4;
  s += `  fips_rev: [${rev0}, ${rev1}, ${rev2}]\n`;
  const nameBytes = buf.slice(off, off + 12);
  const name = new TextDecoder().decode(nameBytes).replace(/\0+$/, "");
  s += `  name:     "${name}"\n`;
  return s;
}

function formatCapabilitiesResp(buf) {
  if (buf.length < 8) return "Error: response too short";
  let s = "CapabilitiesResp:\n" + formatRespHeader(buf);
  if (buf.length < 24) {
    s += `  (truncated — got ${buf.length} bytes)\n`;
    return s;
  }
  s += `  capabilities: ${hexBytes(buf, 8, 16)}\n`;
  return s;
}

// Custom formatters keyed by command ID
// Size-prefixed response: hdr (8 bytes), data_size (u32), data.
function sizedData(buf) {
  if (buf.length < 12) return null;
  const size = buf[8] | (buf[9] << 8) | (buf[10] << 16) | (buf[11] << 24);
  return buf.slice(12, 12 + Math.min(size >>> 0, buf.length - 12));
}

function toHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function toPem(label, der) {
  let b64 = "";
  for (let i = 0; i < der.length; i += 0x8000) b64 += String.fromCharCode(...der.slice(i, i + 0x8000));
  b64 = btoa(b64).match(/.{1,64}/g).join("\n");
  return `-----BEGIN ${label}-----\n${b64}\n-----END ${label}-----\n`;
}

// Decoders that also offer the result as a file: return {text, downloads}.
const NAMED_FORMATTERS = {
  GET_PQ_INFO: (buf) => {
    const key = buf.slice(8, 8 + 2592);
    return {
      text: `PQ.DevID ML-DSA-87 public key (${key.length} bytes):\n${toHex(key)}\n`,
      downloads: [{ name: "pq-devid-public-key.bin", bytes: key }],
    };
  },
  GET_PQ_CSR: (buf) => {
    const der = sizedData(buf);
    return {
      text: `PQ.DevID CSR (${der.length} bytes, DER):\n${toPem("CERTIFICATE REQUEST", der)}`,
      downloads: [{ name: "pq-devid.csr.der", bytes: der }],
    };
  },
  GET_ATTESTED_PQ_CSR: (buf) => {
    const token = sizedData(buf);
    return {
      text: `Attested CSR EAT (${token.length} bytes, CWT-tagged COSE_Sign1):\n${toHex(token)}\n`,
      downloads: [{ name: "pq-devid-attested-csr.cbor", bytes: token }],
    };
  },
  GET_PQ_CERT: (buf) => {
    const der = sizedData(buf);
    return {
      text: `PQ.DevID certificate (${der.length} bytes, DER):\n${toPem("CERTIFICATE", der)}`,
      downloads: [{ name: "pq-devid.crt.der", bytes: der }],
    };
  },
};

function showDownloads(container, downloads) {
  container.replaceChildren();
  for (const d of downloads || []) {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([d.bytes], { type: "application/octet-stream" }));
    a.download = d.name;
    a.textContent = `Download ${d.name}`;
    a.className = "download";
    container.appendChild(a);
  }
}

const CUSTOM_FORMATTERS = {
  0x494E464F: formatFwInfoResp,
  0x46505652: formatFipsVersionResp,
  0x43415053: formatCapabilitiesResp,
};

// Raw request/response display helpers
function formatRawRequest(reqBuf) {
  const n = reqBuf.length;
  let s = `Request (${n} bytes):\n`;
  if (n >= 4) {
    const chksum = readU32LE(reqBuf, 0);
    s += `  chksum: 0x${chksum.toString(16).padStart(8, "0")}\n`;
  }
  if (n > 4) {
    s += `  payload: ${hexBytes(reqBuf, 4, n - 4)}\n`;
  }
  return s;
}

function formatRawResponse(respBuf) {
  if (!respBuf || respBuf.length === 0) {
    return "Response: (empty)\n";
  }
  const n = respBuf.length;
  let s = `Response (${n} bytes):\n`;
  if (n >= 4) {
    const chksum = readU32LE(respBuf, 0);
    s += `  chksum: 0x${chksum.toString(16).padStart(8, "0")}\n`;
  }
  if (n >= 8) {
    const fips = readU32LE(respBuf, 4);
    s += `  fips_status: ${fips === 0 ? "APPROVED (0)" : `0x${fips.toString(16).padStart(8, "0")} (${fips})`}\n`;
  }
  if (n > 8) {
    s += `  data: ${hexBytes(respBuf, 8, n - 8)}\n`;
  }
  return s;
}

function parseHexPayload(hexStr) {
  const cleaned = hexStr.replace(/[\s,]/g, "");
  if (cleaned.length === 0) return new Uint8Array(0);
  if (cleaned.length % 2 !== 0) throw new Error("Hex string must have even number of characters");
  const bytes = new Uint8Array(cleaned.length / 2);
  for (let i = 0; i < cleaned.length; i += 2) {
    const b = parseInt(cleaned.substring(i, i + 2), 16);
    if (isNaN(b)) throw new Error(`Invalid hex at position ${i}: "${cleaned.substring(i, i + 2)}"`);
    bytes[i / 2] = b;
  }
  return bytes;
}

// --- Mailbox Send handler ---

// Run one mailbox command. On the core emulator this uses the non-blocking
// API and steps the emulator from animation frames, so long commands (the
// software ML-DSA commands on 1.x take tens of millions of cycles) keep the
// page responsive; `onProgress(cycles)` reports progress. Returns the
// response bytes, or null if there were none.
let mailboxBusy = false;
async function sendMailbox(cmdId, reqData, onProgress) {
  if (!emulator.mailbox_start) {
    const resp = emulator.mailbox_execute(cmdId, reqData);
    return resp == null ? null : new Uint8Array(resp);
  }
  emulator.mailbox_start(cmdId, reqData);
  const start = Number(emulator.total_steps());
  const STEPS = 200_000;
  const LIMIT = 400_000_000;
  while (emulator.mailbox_busy()) {
    const cycles = Number(emulator.total_steps()) - start;
    if (cycles > LIMIT) throw new Error(`no response after ${LIMIT.toLocaleString()} cycles`);
    await new Promise((resolve) => requestAnimationFrame(resolve));
    emulator.step(STEPS);
    drainOutput();
    if (onProgress) onProgress(cycles + STEPS);
  }
  const resp = emulator.mailbox_finish();
  return resp == null ? null : new Uint8Array(resp);
}

function drainOutput() {
  appendConsole(uartOutput, emulator.get_uart_output());
  appendConsole(logOutput, emulator.get_log());
}

// Pause the run loop for the duration of fn() (which steps the emulator
// itself), then resume it if it was running.
async function withRunLoopPaused(fn) {
  const wasRunning = running;
  if (wasRunning) {
    running = false;
    if (animFrameId) {
      cancelAnimationFrame(animFrameId);
      animFrameId = null;
    }
  }
  mailboxBusy = true;
  btnMboxSend.disabled = true;
  setStepButtonsDisabled(true);
  provisioning?.updateButtons();
  try {
    return await fn();
  } finally {
    mailboxBusy = false;
    btnMboxSend.disabled = !emulator;
    provisioning?.updateButtons();
    updateFuseDisplay();
    updateErrorDecoder();
    updateKeyvaultDisplay();
    if (wasRunning) {
      running = true;
      animFrameId = requestAnimationFrame(runLoop);
    } else {
      setStepButtonsDisabled(!emulator);
    }
  }
}

const mboxDownloads = document.getElementById("mbox-downloads");

btnMboxSend.addEventListener("click", () => {
  if (!emulator) {
    mboxResponse.textContent = "Error: no emulator instance";
    return;
  }
  if (mailboxBusy) return;
  const cmdKey = mboxCmdSelect.value;
  showDownloads(mboxDownloads, []);

  withRunLoopPaused(async () => {
    try {
      if (cmdKey === "CM_SHA_HASH") {
        mboxResponse.textContent = executeCmShaHash(emulator);
        drainOutput();
        return;
      }
      const cmd = COMMAND_INFO[cmdKey];
      if (!cmd) {
        mboxResponse.textContent = `Unknown command: ${cmdKey}`;
        return;
      }
      const id = commandId(cmdKey);
      let output = `Sending ${cmdKey} (0x${id.toString(16).padStart(8, "0")})...\n\n`;

      // Build request
      let reqData;
      const inputMode = getInputMode();
      const fields = fieldsFor(cmdKey);
      if (inputMode === "form" && fields.length > 0) {
        reqData = makeChecksummedRequest(id, serializeFormFields(cmdKey));
      } else if (cmd.hasInput || fields.length > 0) {
        reqData = makeChecksummedRequest(id, parseHexPayload(mboxPayload.value.trim()));
      } else {
        reqData = makeHeaderOnlyRequest(id);
      }
      output += formatRawRequest(reqData) + "\n";
      mboxResponse.textContent = output;

      // Auto-set debug unlock request bits for debug unlock commands
      if (id === 0x50445552 || id === 0x50445554) {
        emulator.set_prod_dbg_unlock_req(true);
      } else if (id === 0x4D445554) {
        emulator.set_manuf_dbg_unlock_req(true);
      }

      const buf = await sendMailbox(id, reqData, (cycles) => {
        mboxResponse.textContent = output + `Running… ${cycles.toLocaleString()} cycles\n`;
      });
      if (buf == null) {
        output += "Response: (no data returned)\n";
      } else {
        output += formatRawResponse(buf);
        const named = NAMED_FORMATTERS[cmdKey];
        const formatter = CUSTOM_FORMATTERS[id];
        if (named) {
          const r = named(buf);
          output += "\n--- Decoded ---\n" + r.text;
          showDownloads(mboxDownloads, r.downloads);
        } else if (formatter) {
          output += "\n--- Decoded ---\n" + formatter(buf);
        }
      }
      mboxResponse.textContent = output;
      drainOutput();
    } catch (err) {
      mboxResponse.textContent += `Error: ${err}\n`;
    }
  });
});

// Start
// Mailbox command availability. Each release's mailbox-commands.json lists
// the command IDs its caliptra-sw defines ({"0x...": NAME}); on 1.x,
// firmware.json also lists each runtime release's commands. A page command
// matches a list entry by name, or else by its 2.x ID (1.x renamed some
// commands, and gave some same-named ML-DSA commands different IDs).
let releaseCommandLists = {}; // release -> {name: id}
let runtimeCommandList = null; // {name: id} for the picked 1.x runtime, if known

function byName(idToName) {
  const out = {};
  for (const [id, name] of Object.entries(idToName)) out[name] = parseInt(id, 16) >>> 0;
  return out;
}

// The ID `cmdKey` has in `list`, or undefined if the list lacks it.
function resolveIn(list, cmdKey) {
  if (!list) return undefined;
  if (cmdKey in list) return list[cmdKey];
  const id = COMMAND_INFO[cmdKey]?.id;
  return Object.values(list).includes(id) ? id : undefined;
}

// The ID to send for `cmdKey` on the loaded release (and runtime).
function commandId(cmdKey) {
  return resolveIn(runtimeCommandList, cmdKey) ??
    resolveIn(releaseCommandLists[RELEASE], cmdKey) ??
    COMMAND_INFO[cmdKey].id;
}

// Tag commands that only some releases (or, on 1.x, some runtime releases)
// support, e.g. "(2.1+)" or "(runtime 1.3+)", and disable the ones the loaded
// release / picked runtime lacks.
function tagRange(all, supported, prefix) {
  if (supported.length === 0 || supported.length === all.length) return null;
  const fromFirst = all.slice(all.indexOf(supported[0]));
  return supported.length === fromFirst.length && supported.every((v, i) => v === fromFirst[i])
    ? `${prefix}${supported[0]}+`
    : `${prefix}${supported.join(", ")} only`;
}

function annotateMailboxCommands() {
  const releases = Object.keys(releaseCommandLists).sort(compareReleases);
  const runtimes = (releaseFirmware?.firmware || []).filter((f) => f.mailbox_commands);
  for (const opt of mboxCmdSelect.querySelectorAll("option")) {
    if (!COMMAND_INFO[opt.value]) continue;
    // Show the ID this release uses (1.x numbers some commands differently).
    opt.dataset.label = `${opt.value} (0x${commandId(opt.value).toString(16).toUpperCase().padStart(8, "0")})`;
    const tags = [];
    let available = true;
    if (releases.length > 1) {
      const supported = releases.filter((rel) => resolveIn(releaseCommandLists[rel], opt.value) !== undefined);
      const tag = tagRange(releases, supported, "");
      if (tag) tags.push(tag);
      if (releaseCommandLists[RELEASE] && !supported.includes(RELEASE)) available = false;
    }
    if (runtimes.length > 1) {
      const lists = runtimes.map((f) => byName(f.mailbox_commands));
      const supported = runtimes.filter((f, i) => resolveIn(lists[i], opt.value) !== undefined).map((f) => f.version);
      const tag = tagRange(runtimes.map((f) => f.version), supported, "runtime ");
      if (tag) tags.push(tag);
      if (runtimeCommandList && resolveIn(runtimeCommandList, opt.value) === undefined) available = false;
    }
    opt.textContent = tags.length ? `${opt.dataset.label} (${tags.join(", ")})` : opt.dataset.label;
    opt.disabled = !available;
    opt.title = available ? "" : `Not available on Caliptra ${RELEASE}${runtimeCommandList ? " with this runtime" : ""}`;
  }
  if (mboxCmdSelect.selectedOptions[0]?.disabled) {
    const first = [...mboxCmdSelect.options].find((o) => !o.disabled);
    if (first) {
      mboxCmdSelect.value = first.value;
      mboxCmdSelect.dispatchEvent(new Event("change"));
    }
  }
  updatePqCard();
  provisioning?.refresh();
}

async function loadMailboxCommandLists() {
  await Promise.all(RELEASES.releases.map(async (rel) => {
    try {
      const r = await fetch(`v${rel}/mailbox-commands.json`);
      if (r.ok) releaseCommandLists[rel] = byName(await r.json());
    } catch (e) {
      console.warn(`Failed to load v${rel}/mailbox-commands.json:`, e);
    }
  }));
  annotateMailboxCommands();
}

// PQ.DevID card (Caliptra 1.x runtime 1.3+): provision the ML-DSA-87 seed,
// then read the public key, CSR and attested CSR.
const pqCard = document.getElementById("pq-card");
const pqStatus = document.getElementById("pq-status");
const pqOutput = document.getElementById("pq-output");
const pqDownloads = document.getElementById("pq-downloads");
const pqSeed = document.getElementById("pq-seed");
const pqButtons = ["pq-provision", "pq-info", "pq-csr", "pq-attested"].map((id) => document.getElementById(id));
pqSeed.value = "5a".repeat(32);

// Shown on releases that define SET_PQ_SEED; usable when the picked runtime
// has it (runtime 1.3+).
function updatePqCard() {
  const releaseList = releaseCommandLists[RELEASE];
  pqCard.hidden = resolveIn(releaseList, "SET_PQ_SEED") === undefined;
  if (pqCard.hidden) return;
  const usable = resolveIn(runtimeCommandList ?? releaseList, "SET_PQ_SEED") !== undefined;
  for (const b of pqButtons) b.disabled = !usable || mailboxBusy;
  if (!usable) {
    pqStatus.textContent = "Needs runtime 1.3 or later";
    pqStatus.className = "status status-warn";
  } else if (pqStatus.textContent === "Needs runtime 1.3 or later") {
    pqStatus.textContent = "";
  }
}

async function runPqStep(label, cmdKey, payload) {
  if (!emulator) {
    pqStatus.textContent = "Run the emulator first";
    pqStatus.className = "status status-warn";
    return;
  }
  if (mailboxBusy) return;
  for (const b of pqButtons) b.disabled = true;
  showDownloads(pqDownloads, []);
  const id = commandId(cmdKey);
  try {
    await withRunLoopPaused(async () => {
      const t0 = performance.now();
      const buf = await sendMailbox(id, makeChecksummedRequest(id, payload), (cycles) => {
        pqStatus.textContent = `${label}: ${(cycles / 1e6).toFixed(1)}M cycles`;
        pqStatus.className = "status running";
      });
      const cycles = pqStatus.textContent.split(": ")[1] || "";
      const secs = ((performance.now() - t0) / 1000).toFixed(1);
      const named = NAMED_FORMATTERS[cmdKey];
      if (named && buf) {
        const r = named(buf);
        pqOutput.textContent = r.text;
        showDownloads(pqDownloads, r.downloads);
      } else {
        pqOutput.textContent = `${cmdKey} succeeded.\n`;
      }
      pqStatus.textContent = `${label}: done (${cycles}, ${secs} s)`;
      pqStatus.className = "status status-ok";
    });
  } catch (err) {
    const code = String(err).match(/MailboxCmdFailed\((\d+)\)/);
    const info = code && lookupError("caliptra", "0x" + (Number(code[1]) >>> 0).toString(16).padStart(8, "0"));
    pqOutput.textContent = `${cmdKey} failed: ${err}${info ? `\n${info.name}: ${info.desc}` : ""}\n`;
    pqStatus.textContent = `${label}: failed`;
    pqStatus.className = "status status-err";
  } finally {
    updatePqCard();
  }
}

document.getElementById("pq-provision").addEventListener("click", () => {
  const seed = parseHexPayload(pqSeed.value.trim());
  if (seed.length !== 32) {
    pqStatus.textContent = `The seed must be 32 bytes; got ${seed.length}`;
    pqStatus.className = "status status-err";
    return;
  }
  runPqStep("Provision seed", "SET_PQ_SEED", seed);
});
document.getElementById("pq-info").addEventListener("click", () => runPqStep("Public key", "GET_PQ_INFO", new Uint8Array(0)));
document.getElementById("pq-csr").addEventListener("click", () => runPqStep("CSR", "GET_PQ_CSR", new Uint8Array(0)));
document.getElementById("pq-attested").addEventListener("click", () => {
  // key_id 1 (PQ.DevID) and a fresh 32-byte nonce.
  const payload = new Uint8Array(36);
  payload[0] = 1;
  crypto.getRandomValues(payload.subarray(4));
  runPqStep("Attested CSR", "GET_ATTESTED_PQ_CSR", payload);
});

// The Provisioning section (provision.js): certificate flows with the test CA.
initProvisioning({
  emulator: () => emulator,
  busy: () => mailboxBusy,
  sendMailbox,
  withRunLoopPaused,
  drainOutput,
  commandId,
  // Whether the loaded release (and, on 1.x, the picked runtime) has the command.
  commandAvailable: (cmdKey) =>
    resolveIn(runtimeCommandList ?? releaseCommandLists[RELEASE], cmdKey) !== undefined,
  makeChecksummedRequest,
  lookupError,
  isMcu: () => emuModeSelect.value === "mcu",
  // The key of the tag on the ROM's IDevID CSR envelope (2.x), or null.
  csrHmacKey: () => (csrHmacKey ? csrHmacKey() : null),
  release: RELEASE,
}).then((p) => {
  provisioning = p;
  if (emulator) provisioning.updateButtons();
});

startup().then(loadMailboxCommandLists);

// Render initial form fields for the default selected command
updateInputSection(mboxCmdSelect.value, getInputMode());
