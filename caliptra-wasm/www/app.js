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
import {
  COMMAND_INFO,
  compareReleases,
  fieldsFor,
  makeChecksummedRequest,
  packFields,
  parseHex,
  resolveIn,
  ROM_ONLY_COMMANDS,
  romCommands,
} from "./mailbox-commands.js";
import { decodeFuses, decodeKeyVault, decodeOtp, decodeResponse, toHex } from "./decode.js";
import { showFuses, showKeyVault, showOtp, showResponse } from "./views.js";
import { MCU_COMMAND_GROUPS, MCU_COMMANDS, mcuFieldsFor, packMcuPayload } from "./mcu-mailbox-commands.js";

let init, CaliptraEmulator, McuEmulator, fwPkHashes, csrHmacKey;
let RELEASES = { default: "2.1", releases: ["2.1"] };
let RELEASE = null;
let ASSETS = ""; // "v<release>/"
const RELEASE_STORAGE_KEY = "caliptra-wasm.release";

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
const stopInRomInput = document.getElementById("stop-in-rom");
const manufUnlockInput = document.getElementById("manuf-unlock");
const btnRun = document.getElementById("btn-run");
const btnStop = document.getElementById("btn-stop");
const btnReset = document.getElementById("btn-reset");
const btnLoadFw = document.getElementById("btn-load-fw");
const pauseSelect = document.getElementById("pause-at");
const statusEl = document.getElementById("status");
const statsEl = document.getElementById("stats");
const uartOutput = document.getElementById("uart-output");
const logOutput = document.getElementById("log-output");
const mboxCmdSelect = document.getElementById("mbox-cmd");
const btnMboxSend = document.getElementById("btn-mbox-send");
const mboxPanel = mailboxPanel("mbox");
const mboxParams = document.getElementById("mbox-params");
const mboxShaAlgo = document.getElementById("mbox-sha-algo");
const mboxShaInput = document.getElementById("mbox-sha-input");
const mboxPayload = document.getElementById("mbox-payload");
const mboxFormFields = document.getElementById("mbox-form-fields");
const mboxRawInput = document.getElementById("mbox-raw-input");
const mcuMboxCmdSelect = document.getElementById("mcu-mbox-cmd");
const btnMcuMboxSend = document.getElementById("btn-mcu-mbox-send");
const mcuMboxFormFields = document.getElementById("mcu-mbox-form-fields");
const mcuMboxRawInput = document.getElementById("mcu-mbox-raw-input");
const mcuMboxPayload = document.getElementById("mcu-mbox-payload");
const mcuMboxPanel = mailboxPanel("mcu-mbox");
const fuseRegisters = document.getElementById("fuse-registers");
const otpPanel = document.getElementById("otp-panel");
const otpMemory = document.getElementById("otp-memory");
const otpRaw = document.getElementById("otp-raw");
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
  if (!val || val === "0x00000000") return null;
  const info = lookupError(source, val);
  if (info) {
    return `${label}: ${val}\n  ${info.name}\n  ${info.desc}`;
  }
  return `${label}: ${val}\n  (unknown error code)`;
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
  if (mode === "form") {
    mboxRawInput.style.display = "none";
    mboxFormFields.style.display = "block";
    renderFormFields(mboxFormFields, fieldsFor(RELEASE, cmdKey), COMMAND_INFO[cmdKey]?.rawImage
      ? "This command takes a firmware image. Switch to Raw hex to enter it."
      : undefined);
  } else {
    mboxFormFields.style.display = "none";
    mboxRawInput.style.display = "block";
    const cmd = COMMAND_INFO[cmdKey];
    if (cmd?.hasInput) {
      mboxPayload.placeholder = cmd.rawImage
        ? "The whole firmware image; it is sent without a checksum"
        : "Payload bytes after the checksum, e.g. 01020304";
      mboxPayload.disabled = false;
    } else {
      mboxPayload.placeholder = "This command takes no payload";
      mboxPayload.disabled = true;
    }
    mboxPayload.value = "";
  }
}

function renderFormFields(container, fields, emptyText = "This command has no parameters.") {
  container.innerHTML = "";
  if (fields.length === 0) {
    const msg = document.createElement("p");
    msg.className = "note";
    msg.textContent = emptyText;
    container.appendChild(msg);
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
    if (["u8", "u16", "u32"].includes(field.type)) {
      input = document.createElement("input");
      input.type = "text";
      input.value = String(field.default ?? 0);
      input.placeholder = "Decimal or 0x\u2026";
      input.spellcheck = false;
    } else if (field.type === "enum") {
      input = document.createElement("select");
      for (const opt of field.options) {
        const o = document.createElement("option");
        o.value = opt.value;
        o.textContent = opt.label;
        input.appendChild(o);
      }
    } else if (field.type === "sha-acc") {
      input = document.createElement("textarea");
      input.rows = 2;
      input.placeholder = "Hex";
      input.spellcheck = false;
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
    }
    input.dataset.fieldName = field.name;

    row.appendChild(input);
    container.appendChild(row);
  }
}

// The text entered in each field of a form.
function formValues(container) {
  const values = {};
  for (const el of container.querySelectorAll("[data-field-name]")) {
    values[el.dataset.fieldName] = el.value;
  }
  return values;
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
  // The MCU ROM loads Caliptra's firmware in MCU mode.
  stopInRomInput.closest(".check").hidden = isMcu;
  manufUnlockInput.closest(".check").hidden = isMcu || !releaseFeatures.subsystem;
  document.getElementById("mcu-mbox-card").hidden = !isMcu;
  // OTP panels only visible in MCU mode
  otpPanel.hidden = !isMcu;
  otpLogPanel.hidden = !isMcu;
}
emuModeSelect.addEventListener("change", updateModeVisibility);
updateModeVisibility();

// The IDevID CSR is requested in manufacturing, so select that lifecycle
// along with it (it can be changed back; the flag works in any lifecycle).
// The page offers this or the debug unlock request, one at a time.
provisioningInput.addEventListener("change", () => {
  if (!provisioningInput.checked) return;
  manufUnlockInput.checked = false;
  if (lifecycleSelect.value === "production") lifecycleSelect.value = "manufacturing";
});

// The ROM takes the manufacturing unlock token only in this configuration.
manufUnlockInput.addEventListener("change", () => {
  if (!manufUnlockInput.checked) return;
  provisioningInput.checked = false;
  lifecycleSelect.value = "manufacturing";
  subsystemModeInput.checked = true;
  debugIntentInput.checked = true;
  stopInRomInput.checked = true;
});
stopInRomInput.addEventListener("change", () => {
  if (!stopInRomInput.checked) manufUnlockInput.checked = false;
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

// The MCU mailbox's command menu and form.
for (const [label, commands] of Object.entries(MCU_COMMAND_GROUPS)) {
  const group = document.createElement("optgroup");
  group.label = label;
  for (const [cmdKey, { id }] of Object.entries(commands)) {
    group.append(new Option(`${cmdKey} (0x${id.toString(16).toUpperCase().padStart(8, "0")})`, cmdKey));
  }
  mcuMboxCmdSelect.append(group);
}

const mcuInputIsRaw = () => document.querySelector('input[name="mcu-mbox-input-mode"]:checked').value === "raw";

function updateMcuInput() {
  const raw = mcuInputIsRaw();
  mcuMboxFormFields.hidden = raw;
  mcuMboxRawInput.hidden = !raw;
  mcuMboxPayload.value = "";
  renderFormFields(mcuMboxFormFields, mcuFieldsFor(RELEASE, mcuMboxCmdSelect.value));
}
mcuMboxCmdSelect.addEventListener("change", updateMcuInput);
for (const radio of document.querySelectorAll('input[name="mcu-mbox-input-mode"]')) {
  radio.addEventListener("change", updateMcuInput);
}
updateMcuInput();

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
let startTime = 0; // when Run was last pressed, and the cycle count then
let startCycles = 0;
let mcuExitReported = false;
let bootErrorReported = false;
let csrReported = false;

// Who takes Caliptra's mailbox commands: "unlock" (the ROM, waiting for the
// manufacturing unlock token), "rom" (the ROM, waiting for firmware) or
// "runtime" (the firmware has been loaded, though it may still be booting).
let stage = "runtime";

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
    bootErrorReported = false;
    csrReported = false;
    stage = "runtime";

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
    } else {
      // Caliptra-only mode
      const vendorPk = vendorPkInput.value.trim();
      const ownerPk = ownerPkInput.value.trim();
      const fw = stopInRomInput.checked ? null : getFw();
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
      if (!fw) {
        stage = "rom";
        // The ROM has not run yet, so it will see the request.
        if (manufUnlockInput.checked) {
          emulator.set_manuf_dbg_unlock_req(true);
          stage = "unlock";
        }
      }
    }

    uartOutput.textContent = "";
    logOutput.textContent = "";
    statsEl.textContent = "";
    setSendDisabled(false);
    updateLoadButton();
    // OTP logging defaults ON in McuEmulator; sync with checkbox state
    emulator.set_otp_logging?.(otpLogEnable.checked);
    applyPauseStatus();
    updateDisplays();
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
  } while (stillRunning && !emulator.paused_at_status() && performance.now() < deadline);

  drainOutput();

  // Update fuse registers periodically (every ~30 frames)
  fuseUpdateCounter++;
  if (fuseUpdateCounter >= 30) {
    fuseUpdateCounter = 0;
    updateDisplays();
  }

  // Update stats
  const steps = Number(emulator.total_steps());
  const elapsed = (performance.now() - startTime) / 1000;
  const mhz = ((steps - startCycles) / elapsed / 1_000_000).toFixed(2);
  statsEl.textContent = `${steps.toLocaleString()} cycles · ${elapsed.toFixed(1)} s · ${mhz} MHz`;

  // The MCU asks the emulator to exit on a fatal ROM/runtime error. It is
  // halted from then on, so stop the run loop and say why instead of
  // silently spinning Caliptra. Run continues stepping Caliptra alone.
  if (isMcu && !mcuExitReported) {
    const exitStatus = emulator.mcu_exit_status();
    if (exitStatus !== undefined) {
      mcuExitReported = true;
      running = false;
      setRunButtons(false);
      const hex = "0x" + (exitStatus >>> 0).toString(16).padStart(8, "0");
      const info = lookupError("mcu", hex);
      setStatus(
        `MCU halted: exit status ${hex}${info ? ` (${info.name})` : ""}`,
        "exited"
      );
      updateDisplays();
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
    updateDisplays();
    return;
  }

  if (emulator.paused_at_status()) {
    running = false;
    showPausedAtStatus();
    return;
  }

  animFrameId = requestAnimationFrame(runLoop);
}

function startRunLoop() {
  running = true;
  animFrameId = requestAnimationFrame(runLoop);
}

function stopRunLoop() {
  running = false;
  cancelAnimationFrame(animFrameId);
}

// --- Pause at a firmware status ---

let bootStatuses = []; // boot-statuses.json

// Offer the statuses that the firmware of the selected mode reports.
function updatePauseOptions() {
  const isMcu = emuModeSelect.value === "mcu";
  const chosen = pauseSelect.value;
  pauseSelect.replaceChildren(new Option("None", ""), ...bootStatuses
    .filter(({ register }) => isMcu || register === "caliptra")
    .map(({ group, register, statuses }) => {
      const el = document.createElement("optgroup");
      el.label = group;
      el.append(...statuses.map(([name, value]) => {
        const shown = register === "milestone" ? `bit ${Math.log2(value)}` : `0x${value.toString(16)}`;
        const option = new Option(`${name} (${shown})`, `${register}:${value}`);
        option.dataset.name = name;
        return option;
      }));
      return el;
    }));
  pauseSelect.value = chosen;
  if (pauseSelect.selectedIndex < 0) pauseSelect.value = "";
}
emuModeSelect.addEventListener("change", updatePauseOptions);

function applyPauseStatus() {
  const [register, value] = pauseSelect.value.split(":");
  const at = (r) => (r === register ? Number(value) : undefined);
  emulator?.set_pause_status(at("caliptra"), at("checkpoint"), at("milestone"));
}
pauseSelect.addEventListener("change", applyPauseStatus);

function showPausedAtStatus() {
  setRunButtons(false);
  setStatus(`Paused at ${pauseSelect.selectedOptions[0].dataset.name}`, "stopped");
  updateDisplays();
}

// The options that are read when the emulator is created.
function setBootInputsDisabled(disabled) {
  for (const el of [
    emuModeSelect, romReleaseSelect, fwReleaseSelect, romFileInput, fwFileInput, socManifestFileInput,
    mcuFwFileInput, mcuRomFileInput, vendorPkInput, ownerPkInput, lifecycleSelect, subsystemModeInput,
    ocpLockInput, debugIntentInput, provisioningInput, stopInRomInput, manufUnlockInput,
  ]) {
    el.disabled = disabled;
  }
}

// Load firmware is offered while Caliptra is in the ROM.
function updateLoadButton() {
  btnLoadFw.hidden = !emulator || stage === "runtime";
  btnLoadFw.disabled = mailboxBusy || stage !== "rom" || !getFw();
  btnLoadFw.title = stage === "unlock"
    ? "The ROM is waiting for MANUF_DEBUG_UNLOCK_REQ_TOKEN"
    : getFw() ? "" : "Choose a firmware bundle and reset";
}

btnLoadFw.addEventListener("click", () => {
  if (!emulator || mailboxBusy || stage !== "rom") return;
  emulator.load_firmware(getFw(), getSocManifest(), getMcuFw());
  stage = "runtime";
  updateLoadButton();
  if (!running) setStatus("Paused: press Run to load the firmware", "stopped");
});

// Button handlers
const startPaused = document.getElementById("start-paused");

btnRun.addEventListener("click", () => {
  if (running) return;
  if (!emulator) {
    if (!createEmulator()) return;
    setBootInputsDisabled(true);
    if (startPaused.checked) {
      setRunButtons(false);
      setStatus("Paused before the first cycle", "stopped");
      return;
    }
  }
  setRunButtons(true);
  setStatus("Running", "running");
  startTime = performance.now();
  startCycles = Number(emulator.total_steps());
  if (mailboxBusy) {
    runAfterCommand = true;
    resumeCommand?.();
  } else {
    startRunLoop();
  }
});

btnStop.addEventListener("click", () => {
  runAfterCommand = false;
  stopRunLoop();
  setRunButtons(false);
  setStatus("Paused", "stopped");
});

function setRunButtons(isRunning) {
  btnRun.disabled = isRunning;
  btnStop.disabled = !isRunning;
  setStepButtonsDisabled(isRunning);
}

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
    if (emulator.paused_at_status()) break;
    remaining -= take;
  }
  drainOutput();
  updateDisplays();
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
  } else if (emulator.paused_at_status()) {
    showPausedAtStatus();
  } else if (statusEl.classList.contains("stopped")) {
    setStatus("Paused", "stopped"); // no longer at a status
  }
}

for (const btn of stepButtons) {
  btn.addEventListener("click", () => {
    const n = parseInt(btn.dataset.step, 10);
    manualStep(n);
  });
}

btnReset.addEventListener("click", () => {
  stopRunLoop();
  if (emulator) {
    emulator.free();
    emulator = null;
  }
  runAfterCommand = false;
  resumeCommand?.();
  uartOutput.textContent = "";
  logOutput.textContent = "";
  mboxPanel.clear();
  mcuMboxPanel.clear();
  statsEl.textContent = "";
  fuseRegisters.replaceChildren();
  otpMemory.replaceChildren();
  shown.clear();
  otpLogOutput.textContent = "";
  otpLogEnable.checked = true;
  errorDecoder.hidden = true;
  errorDecoder.textContent = "";
  keyvaultDisplay.replaceChildren();
  setStatus("Ready", "");
  btnRun.disabled = false;
  btnStop.disabled = true;
  setStepButtonsDisabled(true);
  setSendDisabled(true);
  setBootInputsDisabled(false);
  updateLoadButton();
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

// --- Key vault, fuse registers and OTP memory ---

// What each view shows, as text: a view is drawn again only when its data
// changes, so that a selection or scroll position in it lasts.
const shown = new Map();

function updateView(container, data, draw) {
  if (shown.get(container) === data) return;
  shown.set(container, data);
  try {
    draw(data);
  } catch (e) {
    container.textContent = `Could not show this: ${e}`;
  }
}

function updateOtp() {
  if (!otpMap) return;
  const memory = emulator.get_otp_memory();
  updateView(otpMemory, `${otpRaw.checked} ${toHex(memory)}`,
    () => showOtp(otpMemory, decodeOtp(otpMap, memory), otpRaw.checked));
}

function updateDisplays() {
  if (!emulator) return;
  updateErrorDecoder();
  updateView(fuseRegisters, emulator.get_fuse_registers(),
    (json) => showFuses(fuseRegisters, decodeFuses(json, RELEASE)));
  updateView(keyvaultDisplay, emulator.get_keyvault(),
    (json) => showKeyVault(keyvaultDisplay, decodeKeyVault(json, RELEASE)));
  if (emuModeSelect.value === "mcu") {
    updateOtp();
    updateOtpLog();
  }
}

otpRaw.addEventListener("change", updateDisplays);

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

// --- Mailbox commands ---

function writeU32LE(buf, offset, value) {
  new DataView(buf.buffer).setUint32(offset, value, true);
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

// Execute CM SHA INIT→(UPDATE)*→FINAL. Calls show(text) with the log, then
// show(text, rows) with the digest if it succeeded.
function executeCmShaHash(emu, show) {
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
    return show(s);
  }
  const initBuf = new Uint8Array(initResp);
  s += formatRawResponse(initBuf);
  const initFips = readU32LE(initBuf, 4);
  if (initFips !== 0) {
    s += `  ✗ INIT fips_status: ${initFips}\n`;
    return show(s);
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
      return show(s);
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
    return show(s);
  }
  const finalBuf = new Uint8Array(finalResp);
  s += formatRawResponse(finalBuf);
  const finalFips = readU32LE(finalBuf, 4);
  if (finalFips !== 0) {
    s += `  ✗ FINAL fips_status: ${finalFips}\n`;
    return show(s);
  }
  // Response: [chksum:4][fips_status:4][data_len:4][hash:...]
  const dataLen = readU32LE(finalBuf, 8);
  const hash = finalBuf.slice(12, 12 + Math.min(dataLen, digestLen));
  s += `  ✓ FINAL OK\n`;
  show(s, [{ name: `${algoName} digest`, text: toHex(hash), note: `${hash.length} bytes` }]);
}

function readU32LE(buf, offset) {
  return (
    buf[offset] |
    (buf[offset + 1] << 8) |
    (buf[offset + 2] << 16) |
    (buf[offset + 3] << 24)
  ) >>> 0;
}

// Raw request/response display helpers
function formatRawRequest(reqBuf) {
  const n = reqBuf.length;
  let s = `Request (${n} bytes):\n`;
  if (n >= 4) {
    const chksum = readU32LE(reqBuf, 0);
    s += `  chksum: 0x${chksum.toString(16).padStart(8, "0")}\n`;
  }
  if (n > 4) {
    s += `  payload: ${toHex(reqBuf.slice(4))}\n`;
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
    s += `  data: ${toHex(respBuf.slice(8))}\n`;
  }
  return s;
}

// --- Mailbox Send handler ---

function setSendDisabled(disabled) {
  btnMboxSend.disabled = disabled;
  btnMcuMboxSend.disabled = disabled;
}

// Throws if Caliptra is at a stage that does not take the command. The ROM
// stops with a fatal error on a command it does not take.
function checkStage(cmdId) {
  if (stage === "runtime") return;
  const unlock = cmdId === commandId("MANUF_DEBUG_UNLOCK_REQ_TOKEN");
  if (stage === "unlock" && !unlock) {
    throw new Error("the ROM is waiting for MANUF_DEBUG_UNLOCK_REQ_TOKEN and takes no other command");
  }
  if (stage === "rom" && unlock) {
    throw new Error("the ROM takes this command only after Request manufacturing debug unlock (under Boot options), once per boot");
  }
  if (stage === "rom" && !romCommands(RELEASE).some((cmdKey) => commandId(cmdKey) === cmdId)) {
    throw new Error("the ROM does not take this command. Press Load firmware first");
  }
}

// Step until the runtime takes mailbox commands or, without firmware, until the
// ROM is done with the mailbox. On 2.0 a command sent to the runtime earlier
// leaves the mailbox locked.
// Returns early on a fatal error or after WAIT_LIMIT cycles.
async function waitForBoot() {
  const WAIT_LIMIT = 100_000_000;
  const booting = () => (stage === "runtime" ? !emulator.ready_for_runtime() : csrPending());
  for (let cycles = 0; cycles < WAIT_LIMIT && booting(); cycles += STEPS_PER_POLL) {
    if (bootErrorReported || parseInt(JSON.parse(emulator.get_error_registers()).cptra_fw_error_fatal, 16) !== 0) return;
    await stepEmulator(STEPS_PER_POLL);
  }
}

// Whether the ROM has yet to send the IDevID CSR, for which it needs the
// mailbox.
function csrPending() {
  return emuModeSelect.value !== "mcu" && provisioningInput.checked && !emulator.idevid_csr_envelope();
}

// Run one mailbox command. On the core emulator this uses the non-blocking
// API and steps the emulator from animation frames, so long commands (the
// software ML-DSA commands on 1.x take tens of millions of cycles) keep the
// page responsive; `onProgress(cycles)` reports progress. Returns the
// response bytes, or null if there were none.
let mailboxBusy = false;
async function sendMailbox(cmdId, reqData, onProgress) {
  checkStage(cmdId);
  await waitForBoot();
  if (!emulator.mailbox_start) {
    const resp = emulator.mailbox_execute(cmdId, reqData);
    return resp == null ? null : new Uint8Array(resp);
  }
  emulator.mailbox_start(cmdId, reqData);
  await stepWhile(() => emulator.mailbox_busy(), onProgress);
  let resp;
  try {
    resp = emulator.mailbox_finish();
  } finally {
    // The firmware finishes some commands after the response is read.
    await stepEmulator(STEPS_PER_POLL);
    if (stage === "unlock") stage = "rom";
  }
  return resp == null ? null : new Uint8Array(resp);
}

// Step the emulator from animation frames while busy() is true.
const STEPS_PER_POLL = 200_000;
async function stepWhile(busy, onProgress) {
  const start = Number(emulator.total_steps());
  const LIMIT = 400_000_000;
  while (busy()) {
    const cycles = Number(emulator.total_steps()) - start;
    if (cycles > LIMIT) throw new Error(`no response after ${LIMIT.toLocaleString()} cycles`);
    await stepEmulator(STEPS_PER_POLL);
    onProgress?.(cycles + STEPS_PER_POLL);
  }
}

// Step the emulator in the next animation frame, while the run loop is stopped
// for a command. If the emulator stops at the status to pause at, wait for Run.
// `method` is the emulator's method that steps it; returns what that returns.
let resumeCommand = null; // ends the wait
async function stepEmulator(cycles, method = "step") {
  await new Promise((resolve) => requestAnimationFrame(resolve));
  if (!emulator) throw new Error("the emulator was reset");
  const result = emulator[method](cycles);
  drainOutput();
  if (emulator.paused_at_status()) {
    showPausedAtStatus();
    await new Promise((resolve) => { resumeCommand = resolve; });
    resumeCommand = null;
    if (!emulator) throw new Error("the emulator was reset");
  }
  return result;
}

// Show what the emulator has put out since the last call.
function drainOutput() {
  appendConsole(uartOutput, emulator.get_uart_output());
  appendConsole(logOutput, emulator.get_log());
  if (emuModeSelect.value === "mcu") return;
  if (!bootErrorReported && emulator.boot_error()) {
    bootErrorReported = true;
    appendConsole(uartOutput, emulator.boot_error());
  }
  if (!csrReported && provisioning && emulator.idevid_csr_envelope()) {
    csrReported = true;
    provisioning.csrReceived();
  }
}

// Pause the run loop for the duration of fn() (which steps the emulator
// itself), then resume it if it was running.
let runAfterCommand = false;
async function withRunLoopPaused(fn) {
  runAfterCommand = running;
  stopRunLoop();
  mailboxBusy = true;
  setSendDisabled(true);
  updateLoadButton();
  setStepButtonsDisabled(true);
  provisioning?.updateButtons();
  try {
    return await fn();
  } finally {
    mailboxBusy = false;
    setSendDisabled(!emulator);
    updateLoadButton();
    provisioning?.updateButtons();
    updateDisplays();
    if (runAfterCommand) {
      startRunLoop();
    } else {
      setStepButtonsDisabled(!emulator);
    }
  }
}

// A mailbox panel's output: a message, the decoded response, and the log with
// the raw request and response.
function mailboxPanel(prefix) {
  const [message, decoded, log] = ["message", "decoded", "response"].map((id) => document.getElementById(`${prefix}-${id}`));
  const show = (text, kind) => {
    message.textContent = text;
    message.className = `status status-${kind}`;
  };
  return {
    clear() {
      show("", "");
      showResponse(decoded, []);
      log.textContent = "";
    },
    log(text) { log.append(text); },
    progress(cycles) { show(`Running… ${cycles.toLocaleString()} cycles`, "warn"); },
    response(text, rows) {
      show(text, "ok");
      showResponse(decoded, rows);
    },
    error(text) {
      show(text, "err");
      log.append(`Error: ${text}\n`);
    },
  };
}

// An error, with the name of the Caliptra error code in it.
function errorText(err) {
  const text = String(err.message ?? err);
  const code = text.match(/MailboxCmdFailed\((\d+)\)|Mailbox cmd failed: (0x[0-9a-f]+)/i);
  if (!code) return text;
  const hex = "0x" + Number(code[1] ?? code[2]).toString(16).padStart(8, "0");
  const info = lookupError("caliptra", hex);
  return `Caliptra error ${hex}${info ? ` ${info.name}: ${info.desc}` : ""}`;
}

// The rows of the response to a command, for views.js.
function responseRows(layouts, cmdKey, id, resp) {
  const layout = Object.values(layouts).find((l) => l.id === id) ?? layouts[cmdKey];
  return decodeResponse(cmdKey, layout, resp, (hex) => lookupError("caliptra", hex));
}

btnMboxSend.addEventListener("click", () => {
  if (!emulator || mailboxBusy) return;
  const cmdKey = mboxCmdSelect.value;
  mboxPanel.clear();

  withRunLoopPaused(async () => {
    try {
      if (cmdKey === "CM_SHA_HASH") {
        checkStage(CMD_CM_SHA_INIT);
        await waitForBoot();
        executeCmShaHash(emulator, (text, rows) => {
          mboxPanel.log(text);
          if (rows) mboxPanel.response("CM_SHA commands completed", rows);
          else mboxPanel.error("a CM_SHA command failed");
        });
        drainOutput();
        return;
      }
      const cmd = COMMAND_INFO[cmdKey];
      const id = commandId(cmdKey);
      checkStage(id);
      mboxPanel.log(`Sending ${cmdKey} (0x${id.toString(16).padStart(8, "0")})...\n\n`);

      // Build request
      let reqData;
      const inputMode = getInputMode();
      if (inputMode === "raw" || cmd.rawImage) {
        const payload = parseHex(mboxPayload.value);
        if (cmd.rawImage && payload.length === 0) {
          throw new Error("enter the firmware image as raw hex");
        }
        reqData = cmd.rawImage ? payload : makeChecksummedRequest(id, payload);
      } else {
        const fields = fieldsFor(RELEASE, cmdKey);
        const values = formValues(mboxFormFields);
        reqData = makeChecksummedRequest(id, packFields(fields, values));
        for (const field of fields) {
          if (field.type !== "sha-acc") continue;
          const message = parseHex(values[field.name]);
          emulator.sha_acc_hash_sha384(message);
          mboxPanel.log(`Hashed the ${message.length}-byte message in the SHA accelerator (SHA-384)\n\n`);
        }
      }
      mboxPanel.log((cmd.rawImage ? `Request: firmware image (${reqData.length} bytes)\n` : formatRawRequest(reqData)) + "\n");

      // Auto-set debug unlock request bits for debug unlock commands
      if (id === 0x50445552 || id === 0x50445554) {
        emulator.set_prod_dbg_unlock_req(true);
      } else if (id === 0x4D445554) {
        emulator.set_manuf_dbg_unlock_req(true);
      }

      const buf = await sendMailbox(id, reqData, mboxPanel.progress);
      let result = buf ? `${cmdKey}: ${buf.length}-byte response` : `${cmdKey} succeeded without a response`;
      if (cmdKey === "MANUF_DEBUG_UNLOCK_REQ_TOKEN" && emulator.manuf_dbg_unlock_success) {
        result = `Debug unlock ${emulator.manuf_dbg_unlock_success() ? "succeeded" : "failed"}`;
        mboxPanel.log(`${result}\n\n`);
      }
      mboxPanel.log(formatRawResponse(buf));
      mboxPanel.response(result, responseRows(responseLayouts, cmdKey, id, buf));
      drainOutput();
    } catch (err) {
      const romOnly = stage === "runtime" && ROM_ONLY_COMMANDS.has(cmdKey)
        ? ". Only the ROM takes this command. Reset and tick Stop before loading firmware under Boot options (Caliptra only mode)."
        : "";
      mboxPanel.error(errorText(err) + romOnly);
    }
  });
});

// Why the MCU failed a command. The mailbox gives no reason, but the firmware
// prints the error of a command that was passed on to Caliptra.
function mcuFailureReason(uart) {
  if (uart.includes("Unable to lock mailbox")) return ". Caliptra's mailbox is in use. Try again later.";
  const text = errorText(uart);
  return text === uart ? "" : `. ${text}`;
}

// stepWhile for the MCU, which answers nothing once it has halted.
const stepMcuWhile = (busy, onProgress) => stepWhile(() => {
  if (emulator.mcu_exit_status() !== undefined) throw new Error("the MCU has halted");
  return busy();
}, onProgress);

btnMcuMboxSend.addEventListener("click", () => {
  if (!emulator || mailboxBusy) return;
  const cmdKey = mcuMboxCmdSelect.value;
  const { id } = MCU_COMMANDS[cmdKey];
  mcuMboxPanel.clear();
  mcuMboxPanel.log(`Sending ${cmdKey} (0x${id.toString(16).padStart(8, "0")})...\n\n`);
  withRunLoopPaused(async () => {
    let uartStart = uartOutput.textContent.length;
    try {
      const request = makeChecksummedRequest(id, mcuInputIsRaw()
        ? parseHex(mcuMboxPayload.value)
        : packMcuPayload(RELEASE, cmdKey, formValues(mcuMboxFormFields)));
      mcuMboxPanel.log(formatRawRequest(request) + "\n");
      await stepMcuWhile(() => !emulator.mcu_mailbox_ready(), mcuMboxPanel.progress);
      if (cmdKey.startsWith("MC_PROD_DEBUG_UNLOCK")) emulator.set_prod_dbg_unlock_req(true);

      uartStart = uartOutput.textContent.length;
      emulator.mcu_mailbox_start(id, request);
      await stepMcuWhile(() => emulator.mcu_mailbox_busy(), mcuMboxPanel.progress);
      const resp = emulator.mcu_mailbox_finish();
      mcuMboxPanel.log(formatRawResponse(resp));
      mcuMboxPanel.response(`${cmdKey}: ${resp.length}-byte response`, responseRows(mcuResponseLayouts, cmdKey, id, resp));
    } catch (err) {
      mcuMboxPanel.error(errorText(err) + mcuFailureReason(uartOutput.textContent.slice(uartStart)));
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
let responseLayouts = {}; // the loaded release's responses, by command name
let mcuResponseLayouts = {};
let otpMap = null;
let runtimeCommandList = null; // {name: id} for the picked 1.x runtime, if known

function byName(idToName) {
  const out = {};
  for (const [id, name] of Object.entries(idToName)) out[name] = parseInt(id, 16) >>> 0;
  return out;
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
    if (ROM_ONLY_COMMANDS.has(opt.value)) tags.push("ROM only");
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

// The tables that decode the loaded release's data.
async function loadDecoding() {
  const load = async (file) => {
    const r = await fetch(ASSETS + file);
    if (!r.ok) throw new Error(`${file}: HTTP ${r.status}`);
    return r.json();
  };
  bootStatuses = await load("boot-statuses.json");
  updatePauseOptions();
  responseLayouts = await load("mailbox-responses.json");
  if (RELEASE.startsWith("1.")) return; // no MCU
  mcuResponseLayouts = await load("mcu-mailbox-responses.json");
  otpMap = await load("otp-map.json");
  updateDisplays();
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
  showResponse(pqOutput, []);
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
      showResponse(pqOutput, responseRows(responseLayouts, cmdKey, id, buf));
      pqStatus.textContent = `${label}: done (${cycles}, ${secs} s)`;
      pqStatus.className = "status status-ok";
    });
  } catch (err) {
    pqOutput.textContent = `${cmdKey} failed: ${errorText(err)}`;
    pqStatus.textContent = `${label}: failed`;
    pqStatus.className = "status status-err";
  } finally {
    updatePqCard();
  }
}

document.getElementById("pq-provision").addEventListener("click", () => {
  const seed = parseHex(pqSeed.value.trim());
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
  stepEmulator,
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

loadDecoding().catch((e) => console.warn("Failed to load the decoding tables:", e));
startup().then(loadMailboxCommandLists);

// Render initial form fields for the default selected command
updateInputSection(mboxCmdSelect.value, getInputMode());
