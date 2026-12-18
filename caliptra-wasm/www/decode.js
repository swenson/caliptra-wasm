// Licensed under the Apache-2.0 license
//
// Turn the emulator's raw data (mailbox responses, the key vault, fuse
// registers and OTP memory) into values to show. These functions do not touch
// the page; views.js draws what they return.
//
// Most return rows: {name, text, note, file}. `text` is the value, `note` says
// what it means, and `file` ({name, bytes}) offers the value as a download.

export const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
const hex32 = (v) => "0x" + (v >>> 0).toString(16).padStart(8, "0");

const u32At = (bytes, offset) => new DataView(bytes.buffer, bytes.byteOffset).getUint32(offset, true);

// The little-endian words of `bytes`, whose length is a multiple of 4.
const wordsOf = (bytes) => Array.from({ length: bytes.length / 4 }, (_, i) => u32At(bytes, i * 4));

// A digest that is kept as u32 words.
const digestHex = (words) => words.map((w) => (w >>> 0).toString(16).padStart(8, "0")).join("");
// `hex` with the bytes of each u32 word reversed.
const swapWords = (hex) => hex.replace(/(..)(..)(..)(..)/g, "$4$3$2$1");
// The bytes of little-endian u32 words.
const wordsToHex = (words) => swapWords(digestHex(words));

const isBlank = (bytes) => bytes.every((b) => b === 0);

// The numbers of the bits set in `words`, e.g. [0, 33].
const setBits = (words) =>
  words.flatMap((w, i) => Array.from({ length: 32 }, (_, b) => i * 32 + b).filter((b) => (w >>> (b % 32)) & 1));

// "1, 3–5"
export function ranges(numbers) {
  const out = [];
  for (const n of numbers) {
    const last = out.at(-1);
    if (last && last[1] === n - 1) last[1] = n;
    else out.push([n, n]);
  }
  return out.map(([a, b]) => (a === b ? `${a}` : b === a + 1 ? `${a}, ${b}` : `${a}–${b}`)).join(", ");
}

const revoked = (bits) => (bits.length ? `revoked: ${ranges(bits)}` : "none revoked");
const svnOf = (words) => (setBits(words).at(-1) ?? -1) + 1;
const PQC_KEY_TYPES = { 1: "ML-DSA-87", 3: "LMS" };

const PCR_NAMES = {
  0: "FMC, current", 1: "FMC, journey", 2: "Runtime, current", 3: "Runtime, journey", 31: "Stashed measurements",
};

// ---------------------------------------------------------------- responses

const IMAGE_RESULTS = {
  0xdeadc0de: "authorized", 0xc0dedead: "authorized by the owner only",
  0x21523f21: "not authorized", 0x8bfb95cb: "image hash mismatch",
};
const yesNo = (v) => (v ? "yes" : "no");
const flags = (names) => (v) => setBits([v]).map((b) => names[b] ?? `bit ${b}`).join(", ") || "none";

// What a number in a response means, by field name.
const MEANINGS = {
  fips_status: (v) => (v === 0 ? "approved" : v === 0x55535244 ? "not approved: the digest came from the caller" : "not approved"),
  auth_req_result: (v) => IMAGE_RESULTS[v],
  verify_result: (v) => ({ 0xdeadc0de: "valid", 0x21523f21: "invalid" })[v],
  dpe_result: (v) => (v === 0 ? "success" : "DPE error"),
  attestation_disabled: yesNo,
  tag_verified: yesNo,
  mode: (v) => (v === 0x46495053 ? "FIPS" : undefined),
  image_manifest_pqc_type: (v) => PQC_KEY_TYPES[v],
  debug_policy: flags(["debug firmware active", "debug auth manifest active"]),
  fe_status: (v) => ["unprovisioned", "provisioned", "zeroized", "error"]
    .map((state, s) => [state, [0, 1, 2, 3].filter((i) => ((v >> (2 * i)) & 3) === s)])
    .flatMap(([state, partitions]) => (partitions.length ? [`${state}: partitions ${ranges(partitions)}`] : []))
    .join("; "),
  used_slots_bitmap: (v) => `slots used: ${ranges(setBits([v])) || "none"}`,
};

// The field that gives the number of valid bytes in a field, where the name
// does not follow one of the usual patterns.
const SIZE_FIELDS = { certify_key_resp: ["size", "info.chunk_len"] };

function sizeFieldOf(name, values) {
  const names = [`${name}_size`, `${name}_len`, ...(SIZE_FIELDS[name] ?? ["data_len", "data_size"])];
  return names.find((n) => values.has(n));
}

// The first DER element of `bytes`: its length, or 0 if there is none.
function derLength(bytes) {
  if (bytes[0] !== 0x30 || bytes.length < 4) return 0;
  const n = bytes[1] & 0x7f;
  const length = bytes[1] < 0x80 ? 2 + bytes[1]
    : n <= 2 ? 2 + n + bytes.slice(2, 2 + n).reduce((len, b) => len * 256 + b, 0)
    : Infinity;
  return length <= bytes.length ? length : 0;
}

// The certificates or certificate requests that `bytes` holds back to back, or
// null if it holds something else.
function splitDer(bytes) {
  const items = [];
  for (let at = 0; at < bytes.length;) {
    const length = derLength(bytes.slice(at));
    if (!length) return null;
    const der = bytes.slice(at, at + length);
    // Both start SEQUENCE { SEQUENCE { ...: a certificate's body begins with
    // the tag [0] of its version, a request's with the version itself.
    const headerSize = (i) => (der[i + 1] < 0x80 ? 2 : 2 + (der[i + 1] & 0x7f));
    const first = der[headerSize(0) + headerSize(headerSize(0))];
    if (first !== 0xa0 && first !== 0x02) return null;
    items.push({ der, label: first === 0xa0 ? "CERTIFICATE" : "CERTIFICATE REQUEST" });
    at += length;
  }
  return items.length ? items : null;
}

function toPem({ der, label }) {
  const b64 = btoa(Array.from(der, (b) => String.fromCharCode(b)).join(""));
  return `-----BEGIN ${label}-----\n${b64.match(/.{1,64}/g).join("\n")}\n-----END ${label}-----\n`;
}

const PCR_LOG_IDS = [
  "", "device status", "vendor public key hash", "owner public key hash", "FMC measurement",
  "stashed measurement", "runtime measurement", "firmware manifest",
];
const PCR_LOG_ENTRY_SIZE = 56;

function pcrLog(bytes) {
  const entries = [];
  for (let at = 0; at + PCR_LOG_ENTRY_SIZE <= bytes.length; at += PCR_LOG_ENTRY_SIZE) {
    const id = bytes[at] | (bytes[at + 1] << 8);
    if (id === 0) continue; // unused
    const data = toHex(bytes.slice(at + 8, at + PCR_LOG_ENTRY_SIZE));
    entries.push(`${entries.length}: ${PCR_LOG_IDS[id] ?? `entry ID ${id}`}, PCRs ${ranges(setBits([u32At(bytes, at + 4)]))}\n   ${data}`);
  }
  return { text: entries.join("\n"), note: `${entries.length} entries` };
}

const CAPABILITIES = {
  0: "ROM base", 1: "ROM OCP LOCK", 2: "ROM stable owner key", 64: "runtime base", 65: "runtime OCP LOCK",
};
const DPE_RESPONSE_MAGIC = 0x44504552; // "DPER"
const DPE_PROFILES = { 3: "P-256 SHA-256", 4: "P-384 SHA-384", 5: "ML-DSA-87" };

// Decoders of particular byte fields, by field name or command.
function bytesMeaning(cmdKey, name, bytes) {
  if (name === "capabilities") {
    const words = wordsOf(bytes.slice().reverse());
    return { note: setBits(words).map((b) => CAPABILITIES[b] ?? `bit ${b}`).join(", ") };
  }
  if (name === "pcrs") {
    const pcrs = Array.from({ length: bytes.length / 48 }, (_, i) => bytes.slice(i * 48, (i + 1) * 48));
    const blank = pcrs.flatMap((pcr, i) => (isBlank(pcr) ? [i] : []));
    return {
      text: pcrs.flatMap((pcr, i) => (isBlank(pcr) ? [] : [`PCR ${i}: ${toHex(pcr)}`])).join("\n"),
      note: blank.length ? `PCRs ${ranges(blank)} are zero` : "",
    };
  }
  if (name === "hpke_handles") {
    const words = wordsOf(bytes);
    return { text: words.flatMap((w, i) => (i % 2 ? [] : [`handle ${hex32(w)}, algorithms ${hex32(words[i + 1])}`])).join("\n") };
  }
  if (cmdKey === "GET_PCR_LOG") return pcrLog(bytes);
  const [magic, status, profile] = bytes.length >= 12 ? wordsOf(bytes.slice(0, 12)) : [];
  if (magic === DPE_RESPONSE_MAGIC) {
    return { note: `${bytes.length} bytes, DPE status ${hex32(status)}${status ? "" : " (success)"}, profile ${DPE_PROFILES[profile] ?? profile}` };
  }
  if (name === "name" || name === "version") {
    const text = new TextDecoder().decode(bytes).replace(/\0+$/, "");
    if (/^[\x20-\x7e]+$/.test(text)) return { text };
  }
  return null;
}

// Values from this size on are offered as files.
const FILE_SIZE = 256;

function bytesRow(cmdKey, name, bytes) {
  const row = { name, text: toHex(bytes) };
  const stem = `${cmdKey}-${name}`.toLowerCase().replace(/[^a-z0-9]+/g, "-");
  // An attested CSR or attestation is a CBOR token.
  const type = cmdKey.includes("ATTEST") ? "cbor" : "bin";
  if (bytes.length >= FILE_SIZE) row.file = { name: `${stem}.${type}`, bytes };
  const ders = splitDer(bytes);
  if (ders) {
    const what = ders[0].label.toLowerCase();
    row.text = ders.map(toPem).join("");
    row.note = ders.length > 1 ? `${ders.length} ${what}s, ${bytes.length} bytes` : `${what}, ${bytes.length} bytes`;
    row.file = { name: `${stem}.der`, bytes };
    return row;
  }
  if (bytes.length === 0) return { name, text: "", note: "empty" };
  if (isBlank(bytes)) return { name, text: "", note: `all ${bytes.length} bytes are zero` };
  return { ...row, note: `${bytes.length} bytes`, ...bytesMeaning(cmdKey, name, bytes) };
}

function numberRow(name, value, lookupError) {
  const row = { name, text: value < 0x10000 ? String(value) : hex32(value), note: MEANINGS[name]?.(value) };
  if (name.endsWith("_error")) {
    row.text = hex32(value);
    row.note = value === 0 ? "none" : lookupError?.(hex32(value))?.name;
  }
  return row;
}

function wordsRow(name, words, bytes) {
  if (name === "reset_ctrs") {
    const used = words.flatMap((count, i) => (count ? [`PCR ${i}: ${count}`] : []));
    return { name, text: used.join(", "), note: used.length ? "" : "no PCR was reset" };
  }
  if (name === "fips_rev") {
    const [hardware, romAndFmc, firmware] = words;
    const packed = (v) => `${v >>> 11}.${(v >>> 6) & 0x1f}.${v & 0x3f}`;
    return {
      name, text: words.map(hex32).join(", "),
      note: `hardware ${hex32(hardware)}, ROM ${packed(romAndFmc & 0xffff)}, FMC ${packed(romAndFmc >>> 16)}, ` +
        `firmware ${firmware >>> 24}.${(firmware >>> 16) & 0xff}.${firmware & 0xffff}`,
    };
  }
  if (isBlank(bytes)) return { name, text: "", note: `all ${bytes.length} bytes are zero` };
  return { name, text: /digest|hash/.test(name) ? digestHex(words) : toHex(bytes), note: `${bytes.length} bytes` };
}

// The rows of a mailbox response, without the checksum, the reserved fields and
// the sizes of other fields.
// `layout` is the command's entry in mailbox-responses.json; commands without
// one return the header alone. `lookupError("0x...")` gives {name} for an error
// code of Caliptra, or null.
export function decodeResponse(cmdKey, layout, resp, lookupError) {
  if (!resp || resp.length < 8) return [];
  let rows = [numberRow("fips_status", u32At(resp, 4))];
  const values = new Map();
  for (const [path, offset, size, kind] of layout?.fields ?? []) {
    const name = path.replace(/^(hdr\.|header\.)+/, "");
    if (offset < 8 || offset >= resp.length || /(^|[._])(reserved|padding)$/.test(name)) continue;
    if (kind === "bytes") {
      const sizeField = sizeFieldOf(name, values);
      rows = rows.filter((row) => row.name !== sizeField);
      const bytes = resp.slice(offset, offset + Math.min(size, values.get(sizeField) ?? size));
      rows.push(bytesRow(cmdKey, name, bytes));
      continue;
    }
    const bytes = resp.slice(offset, offset + size);
    if (bytes.length < size) break;
    if (kind === "u32[]") {
      rows.push(wordsRow(name, wordsOf(bytes), bytes));
    } else {
      const value = bytes.reduceRight((v, b) => v * 256 + b, 0);
      values.set(name, value);
      rows.push(numberRow(name, value, lookupError));
    }
  }
  return rows;
}

// ---------------------------------------------------------------- key vault

// The uses a key is allowed for, from bit 9 of its control register. The number
// of the key's last word is in the 4 bits above them.
const KEY_USES_1X = ["HMAC key", "HMAC data", "SHA data", "ECC private key", "ECC seed", "ECC data"];
const KEY_USES_2X = [
  "HMAC key", "HMAC data", "ML-DSA seed", "ECC private key", "ECC seed", "AES key", "ML-KEM seed", "ML-KEM message",
];

// The key vault, from get_keyvault()'s JSON: the keys and PCRs that are in
// use, and the numbers of the others.
export function decodeKeyVault(json, release) {
  const snapshot = JSON.parse(json);
  const uses = release.startsWith("1.") ? KEY_USES_1X : KEY_USES_2X;
  const keys = [], emptyKeys = [], pcrs = [], emptyPcrs = [];
  snapshot.keys.forEach((value, slot) => {
    const control = parseInt(snapshot.key_control[slot], 16);
    const zero = /^0*$/.test(value);
    // Slots that were only cleared hold a debug fill pattern.
    if (control === 0 && /^(0*|a*|5*)$/.test(value)) return emptyKeys.push(slot);
    const size = (((control >>> (9 + uses.length)) & 0xf) + 1) * 4;
    const rest = value.slice(size * 2);
    keys.push({
      slot, size, control: snapshot.key_control[slot],
      value: zero ? "" : /^0*$/.test(rest) ? value.slice(0, size * 2) : value,
      uses: uses.filter((_, b) => (control >>> (9 + b)) & 1),
      locks: ["write", "use"].filter((_, b) => (control >>> b) & 1),
    });
  });
  snapshot.pcrs.forEach((value, pcr) => {
    const control = parseInt(snapshot.pcr_control[pcr], 16);
    const zero = /^0*$/.test(value);
    if (zero && control === 0) return emptyPcrs.push(pcr);
    pcrs.push({
      pcr, name: PCR_NAMES[pcr] ?? "", control: snapshot.pcr_control[pcr],
      // The snapshot has each word of the digest in little-endian order.
      value: zero ? "" : swapWords(value),
      locks: control & 1 ? ["clear"] : [],
    });
  });
  return { keys, emptyKeys, pcrs, emptyPcrs };
}

// ------------------------------------------------------------ fuse registers

const KEY_ID_ALGORITHMS = ["SHA-1", "SHA-256", "SHA-384", "SHA-512", "from the fuses"];

function certAttrNote(words, oneX) {
  const serial = words.slice(oneX ? 7 : 12, oneX ? 11 : 16);
  const ueid = `UEID type ${words[oneX ? 6 : 11]}, serial number ${wordsToHex(serial)}`;
  if (oneX) return `key ID: ${KEY_ID_ALGORITHMS[[0, 1, 2, 4][words[0] & 3]]}, ${ueid}`;
  const algorithm = (shift) => KEY_ID_ALGORITHMS[(words[0] >>> shift) & 7] ?? "invalid";
  return `ECC key ID: ${algorithm(0)}, ML-DSA key ID: ${algorithm(3)}, ${ueid}`;
}

// A fuse register's value and meaning. `words` are its 32-bit words.
function fuseRow(name, words, release) {
  const bare = name.replace(/^fuse_/, "");
  const zero = words.every((w) => w === 0);
  if (zero && /(hash|token|cert_attr|hsm_id)$/.test(bare)) return { text: "", note: "not set" };
  if (/(hash|token)$/.test(bare)) return { text: digestHex(words) };
  if (bare === "idevid_manuf_hsm_id") return { text: wordsToHex(words) };
  if (bare === "idevid_cert_attr") return { text: wordsToHex(words), note: certAttrNote(words, release.startsWith("1.")) };
  if (bare === "soc_manifest_svn" && release === "2.2") {
    return { text: String(words[0]), note: `owner's manifest: ${words[2]}` };
  }
  if (bare === "soc_manifest_max_svn") return { text: String(words[0] & 0xff) };
  if (/svn$/.test(bare)) return { text: String(svnOf(words)), note: `bits burned: ${ranges(setBits(words)) || "none"}` };
  if (/revocation$|hash_mask$/.test(bare)) return { text: hex32(words[0]), note: revoked(setBits(words)) };
  if (/^(anti_rollback_disable|lms_verify)$/.test(bare)) return { text: String(words[0]), note: yesNo(words[0] & 1) };
  if (bare === "pqc_key_type") return { text: String(words[0]), note: PQC_KEY_TYPES[words[0]] ?? "not set" };
  if (bare === "life_cycle") {
    return { text: String(words[0]), note: { 0: "unprovisioned", 1: "manufacturing", 3: "production" }[words[0]] };
  }
  return { text: hex32(words[0]) };
}

// The rows of the fuse registers, from get_fuse_registers()'s JSON.
export function decodeFuses(json, release) {
  const registers = new Map();
  for (const [key, value] of Object.entries(JSON.parse(json))) {
    const name = key.replace(/\[\d+\]$/, "");
    if (!registers.has(name)) registers.set(name, []);
    registers.get(name).push(parseInt(value, 16));
  }
  return [...registers].map(([name, words]) => ({ name, ...fuseRow(name, words, release) }));
}

// ---------------------------------------------------------------- OTP memory

// Bits of a fuse, with its redundant copies merged.
function fuseBits(words, layout, bits, copies) {
  const raw = new Set(setBits(words));
  const needed = layout.includes("MajorityVote") ? Math.ceil(copies / 2) : 1;
  return Array.from({ length: bits }, (_, i) => i).filter((i) => {
    let set = 0;
    for (let copy = 0; copy < copies; copy++) set += raw.has(i * copies + copy);
    return set >= needed;
  });
}

function otpFuseRow(name, bytes, [layout, bits, copies], lifecycle) {
  if (name === "lc_state") return { text: lifecycle.states[toHex(bytes)] ?? toHex(bytes) };
  if (name === "lc_transition_count") return { text: String(lifecycle.counts[toHex(bytes)] ?? toHex(bytes)) };
  const words = wordsOf(bytes);
  if (/pk_hash(_\d+)?$|manuf_debug_unlock_token$/.test(name)) return { text: digestHex(words) };
  if (/max_svn$/.test(name)) return { text: String(words[0]) };
  if (/svn(_\d+)?$/.test(name) && layout === "Single") {
    return { text: String(svnOf(words)), note: `bits burned: ${ranges(setBits(words))}` };
  }
  if (layout === "Single" && bits > 32) return { text: toHex(bytes), note: `${bytes.length} bytes` };

  const set = fuseBits(words, layout, bits, copies);
  if (/pqc_key_type/.test(name) && layout.startsWith("OneHot")) return { text: PQC_KEY_TYPES[set.length === 1 ? 1 : 3] };
  if (layout.startsWith("OneHot")) return { text: String(set.length), note: `of ${bits} bits burned` };
  if (bits === 1) return { text: yesNo(set.length) };
  const value = set.reduce((v, b) => v + 2 ** b, 0);
  if (/revocation|hash_valid$/.test(name)) return { text: hex32(value), note: revoked(set) };
  if (/anti_rollback_disable$/.test(name)) return { text: String(value), note: yesNo(value) };
  return { text: hex32(value) };
}

function groupNames(names) {
  const numbers = new Map();
  for (const name of names) {
    const [, prefix, number] = name.match(/^(.*?_)(\d+)$/) ?? [, name];
    numbers.set(prefix, [...(numbers.get(prefix) ?? []), ...(number ? [Number(number)] : [])]);
  }
  return [...numbers].map(([prefix, list]) => prefix + (list.length ? ranges(list) : ""));
}

// OTP memory by partition. `map` is the release's otp-map.json. Each partition
// has the rows of its programmed fuses and the names of its blank ones, with
// numbered fuses together ("vendor_pk_hash_1–15").
export function decodeOtp(map, memory) {
  return map.partitions.map(({ name, offset, size, secret, digest, zeroizable, fuses }) => {
    const part = (at, length) => memory.slice(at, at + length);
    const rows = [], blank = [];
    for (const [fuse, at, length, ...layout] of fuses) {
      const bytes = part(at, length);
      if (isBlank(bytes)) blank.push(fuse);
      else if (secret) rows.push({ name: fuse, offset: at, text: toHex(bytes), note: "scrambled" });
      else rows.push({ name: fuse, offset: at, ...otpFuseRow(fuse, bytes, layout, map.lifecycle) });
    }
    const locked = digest !== null && !isBlank(part(digest, 8));
    if (locked) rows.push({ name: "digest", offset: digest, text: toHex(part(digest, 8)), note: "locks the partition" });
    return {
      name: name.replace(/_partition(?=_\d+$|$)/, ""), offset, size, secret, locked,
      zeroized: zeroizable && !isBlank(part(digest + 8, 8)),
      bytes: part(offset, size), rows, blank: groupNames(blank),
    };
  });
}

// A hex dump with offsets and ASCII, 16 bytes to a line.
export function hexDump(bytes, offset) {
  const lines = [];
  for (let i = 0; i < bytes.length; i += 16) {
    const line = bytes.slice(i, i + 16);
    const hex = Array.from(line, (b) => b.toString(16).padStart(2, "0")).join(" ");
    const ascii = Array.from(line, (b) => (b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : ".")).join("");
    lines.push(`0x${(offset + i).toString(16).padStart(4, "0")}: ${hex.padEnd(48)} ${ascii}`);
  }
  return lines.join("\n");
}
