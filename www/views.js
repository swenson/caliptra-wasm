// Licensed under the Apache-2.0 license
//
// Draws what decode.js returns: mailbox responses, the key vault, fuse
// registers and OTP memory.

import { hexDump, ranges } from "./decode.js";

function el(tag, className, ...children) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  node.append(...children);
  return node;
}

const tag = (text, kind = "") => el("span", `tag ${kind}`.trim(), text);
// Puts a space between inline nodes, so that their text also copies as words.
const spaced = (nodes) => nodes.flatMap((node, i) => (i ? [" ", node] : [node]));
const hexOffset = (v) => "0x" + v.toString(16).padStart(4, "0");

function downloadLink({ name, bytes }) {
  const a = el("a", "download", `Download ${name}`);
  a.href = URL.createObjectURL(new Blob([bytes], { type: "application/octet-stream" }));
  a.download = name;
  return a;
}

// A value, with its meaning and download. Long values scroll.
const valueCell = ({ text, note, file }) => el("td", "", el("div", "value-line",
  ...(text ? [el("div", text.length > 400 ? "value long" : "value", text)] : []),
  ...(note ? [el("div", "hint", note)] : []),
  ...(file ? [downloadLink(file)] : [])));

function table(headings, rows, className = "") {
  const head = el("tr", "", ...headings.map((h) => el("th", "", h)));
  return el("div", "table-wrap", el("table", `table values ${className}`.trim(), el("thead", "", head), el("tbody", "", ...rows)));
}

const nameCell = (name) => el("th", "mono", name);
const valueRows = (rows) => rows.map((row) => el("tr", "", nameCell(row.name), valueCell(row)));

// Replaces what `container` shows with a mailbox response's rows.
export function showResponse(container, rows) {
  for (const a of container.querySelectorAll("a.download")) URL.revokeObjectURL(a.href);
  container.replaceChildren(...(rows.length ? [table(["Field", "Value"], valueRows(rows))] : []));
}

export function showFuses(container, rows) {
  container.replaceChildren(table(["Register", "Value"], valueRows(rows)));
}

const locksCell = (locks) => el("td", "", ...(locks.length ? spaced(locks.map((l) => tag(`${l} locked`, "warn"))) : ["–"]));
const vaultValue = (value) => valueCell(value ? { text: value } : { note: "zero" });

// The key vault, from decodeKeyVault().
export function showKeyVault(container, { keys, emptyKeys, pcrs, emptyPcrs }) {
  const section = (title, headings, rows, empty) => [
    el("h3", "", title),
    ...(rows.length ? [table(headings, rows, "vault")] : []),
    ...(empty.length ? [el("p", "hint", `Empty: ${ranges(empty)}`)] : []),
  ];
  const keyRows = keys.map((key) => {
    const row = el("tr", "", nameCell(String(key.slot)), el("td", "", ...spaced(key.uses.map((use) => tag(use)))),
      locksCell(key.locks), el("td", "nowrap", `${key.size} bytes`), vaultValue(key.value));
    row.title = `Control register ${key.control}`;
    return row;
  });
  const pcrRows = pcrs.map((pcr) => {
    const row = el("tr", "", nameCell(String(pcr.pcr)), el("td", "nowrap", pcr.name || "–"), locksCell(pcr.locks), vaultValue(pcr.value));
    row.title = `Control register ${pcr.control}`;
    return row;
  });
  container.replaceChildren(
    ...section("Keys", ["Slot", "Allowed uses", "Locks", "Size", "Value"], keyRows, emptyKeys),
    ...section("PCRs", ["PCR", "Measures", "Locks", "Value"], pcrRows, emptyPcrs),
  );
}

// OTP memory by partition, from decodeOtp(). Programmed partitions start open.
// `raw` shows the partitions' bytes instead of their fuses.
export function showOtp(container, partitions, raw) {
  const wasOpen = new Map([...container.querySelectorAll("details")].map((d) => [d.dataset.name, d.open]));
  container.replaceChildren(...partitions.map((part) => {
    const programmed = part.rows.length > 0;
    const badges = [
      ...(part.secret ? [tag("secret", "warn")] : []),
      ...(part.locked ? [tag("locked", "warn")] : []),
      ...(part.zeroized ? [tag("zeroized", "bad")] : []),
      programmed ? tag("programmed", "good") : tag("blank"),
    ];
    const summary = el("summary", "", ...spaced([el("span", "mono", part.name), ...badges,
      el("span", "hint", `${hexOffset(part.offset)}, ${part.size} bytes`)]));
    const body = raw
      ? [el("div", "console pre", hexDump(part.bytes, part.offset))]
      : [
          ...(programmed ? [table(["Offset", "Fuse", "Value"], part.rows.map((row) =>
            el("tr", "", el("td", "mono", hexOffset(row.offset)), nameCell(row.name), valueCell(row))))] : []),
          ...(part.blank.length ? [el("p", "hint", `Blank: ${part.blank.join("; ")}`)] : []),
        ];
    const details = el("details", "partition", summary, ...body);
    details.dataset.name = part.name;
    details.open = wasOpen.get(part.name) ?? programmed;
    return details;
  }));
}
