#!/usr/bin/env node
// Licensed under the Apache-2.0 license
//
// Emulation speed benchmark for the WASM modules in www/v<release>/.
//
// Loads a release's module in Node (V8, the engine Chrome uses) and boots it
// from the default images the way the page does, with no page around it:
//
//   caliptra  Caliptra core with the subsystem boot flow, until the runtime
//             takes mailbox commands. Most of this boot runs inside the
//             emulator's constructor, as it does on the page.
//   mcu       Caliptra + MCU, until the MCU runtime reaches its main loop.
//
// Prints the wall time of each boot and, for the stepped part, the emulated
// cycles and the speed in MHz (million cycles per second). Each run then
// steps --after more cycles and prints their speed: what the page does once
// booted, with the firmware waiting for commands.
//
// Usage:
//   node tests/bench/boot-bench.mjs [--release 2.1]... [--mode caliptra|mcu]...
//       [--runs N] [--after CYCLES] [--www DIR] [--json FILE]
//
// By default: the default release, both modes (core only for 1.x), 3 runs,
// 10M cycles after boot. The best run is reported, since slower runs measure
// other load on the host.

import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const args = process.argv.slice(2);
const opts = { release: [], mode: [], runs: 3, after: 10_000_000, www: null, json: null };
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === "--release") opts.release.push(args[++i]);
  else if (a === "--mode") opts.mode.push(args[++i]);
  else if (a === "--runs") opts.runs = Number(args[++i]);
  else if (a === "--after") opts.after = Number(args[++i]);
  else if (a === "--www") opts.www = args[++i];
  else if (a === "--json") opts.json = args[++i];
  else {
    console.error(`unknown argument ${a}`);
    process.exit(2);
  }
}

const WWW = resolve(opts.www || join(dirname(fileURLToPath(import.meta.url)), "..", "..", "www"));
const versions = JSON.parse(readFileSync(join(WWW, "versions.json"), "utf8"));
const releases = opts.release.length ? opts.release : [versions.default];

// Cycles stepped between reads of the UART output and the log.
const CHUNK = 50_000;
const MAX_CYCLES = 400_000_000;
const MCU_BOOTED = "[mcu-runtime] Entering main loop.";

// Caliptra and the MCU share one UART stream, so lines they print at the same
// time interleave. A marker counts as seen if its characters appear in order
// within a window a few times its length.
function seen(uart, needle) {
  if (uart.includes(needle)) return true;
  const maxSpan = needle.length * 4;
  for (let start = uart.indexOf(needle[0]); start !== -1; start = uart.indexOf(needle[0], start + 1)) {
    let j = 1;
    const end = Math.min(uart.length, start + maxSpan);
    for (let i = start + 1; i < end && j < needle.length; i++) {
      if (uart[i] === needle[j]) j++;
    }
    if (j === needle.length) return true;
  }
  return false;
}

// Times --after more cycles, stepped the same way, and frees `emu`.
function finish(emu, t0, t1) {
  const t2 = performance.now();
  const cycles = Number(emu.total_steps());
  for (let left = opts.after; left > 0; left -= CHUNK) {
    emu.step(Math.min(left, CHUNK));
    emu.get_uart_output();
    emu.get_log();
  }
  const t3 = performance.now();
  emu.free();
  return { create_s: (t1 - t0) / 1000, step_s: (t2 - t1) / 1000, cycles, after_s: (t3 - t2) / 1000 };
}

function bootCaliptra(mod, dir) {
  const read = (name) => new Uint8Array(readFileSync(join(dir, name)));
  const info = JSON.parse(readFileSync(join(dir, "build-info.json"), "utf8"));
  const subsystem = info.features?.subsystem !== false;
  let rom, fw, vendor, owner;
  if (info.default_rom) {
    // 1.x: official releases, picked from firmware.json.
    const list = JSON.parse(readFileSync(join(dir, "firmware.json"), "utf8"));
    rom = read(list.roms.find((r) => r.id === info.default_rom).file);
    fw = read(list.firmware.find((f) => f.id === info.default_firmware).file);
    ({ vendor_pk_hash: vendor, owner_pk_hash: owner } = JSON.parse(mod.fw_pk_hashes(fw)));
  } else {
    rom = read("default-rom.bin");
    fw = read("default-fw.bin");
    ({ vendor_pk_hash: vendor, owner_pk_hash: owner } = JSON.parse(readFileSync(join(dir, "defaults.json"), "utf8")));
  }
  const t0 = performance.now();
  const emu = new mod.CaliptraEmulator(
    rom,
    vendor,
    owner,
    fw,
    subsystem ? read("default-soc-manifest.bin") : undefined,
    "production",
    subsystem,
    !!info.features?.ocp_lock,
    subsystem ? read("default-mcu-runtime.bin") : undefined,
    false,
    "",
    false,
  );
  const t1 = performance.now();
  let uart = "";
  while (!uart.includes("listening for mailbox commands")) {
    if (Number(emu.total_steps()) > MAX_CYCLES) throw new Error(`runtime not ready:\n${uart.slice(-2000)}`);
    if (emu.boot_error()) throw new Error(emu.boot_error());
    emu.step(CHUNK);
    uart += emu.get_uart_output();
    emu.get_log();
  }
  return finish(emu, t0, t1);
}

function bootMcu(mod, dir) {
  const read = (name) => new Uint8Array(readFileSync(join(dir, name)));
  const t0 = performance.now();
  const emu = new mod.McuEmulator(
    read("default-rom.bin"),
    read("default-fw.bin"),
    read("default-soc-manifest.bin"),
    read("default-mcu-rom.bin"),
    read("default-mcu-runtime.bin"),
    false,
    "",
  );
  const t1 = performance.now();
  let uart = "";
  while (!seen(uart, MCU_BOOTED)) {
    if (Number(emu.total_steps()) > MAX_CYCLES || emu.mcu_exit_status() !== undefined) {
      throw new Error(`MCU runtime not reached (exit status ${emu.mcu_exit_status()}):\n${uart.slice(-2000)}`);
    }
    emu.step(CHUNK);
    uart += emu.get_uart_output();
    emu.get_log();
  }
  return finish(emu, t0, t1);
}

const results = [];
for (const rel of releases) {
  const dir = join(WWW, `v${rel}`);
  const mod = await import(pathToFileURL(join(dir, "caliptra_wasm_demo.js")).href);
  const wasm = readFileSync(join(dir, "caliptra_wasm_demo_bg.wasm"));
  mod.initSync({ module: wasm });
  const modes = opts.mode.length ? opts.mode : mod.McuEmulator ? ["caliptra", "mcu"] : ["caliptra"];
  for (const mode of modes) {
    let best = null;
    for (let run = 0; run < opts.runs; run++) {
      const r = mode === "mcu" ? bootMcu(mod, dir) : bootCaliptra(mod, dir);
      r.total_s = r.create_s + r.step_s;
      if (!best || r.total_s < best.total_s) best = r;
    }
    const mhz = best.cycles / best.step_s / 1e6;
    const afterMhz = opts.after / best.after_s / 1e6;
    results.push({ release: rel, mode, wasm_bytes: wasm.length, ...best, step_mhz: mhz, after_mhz: afterMhz });
    console.log(
      `${rel} ${mode.padEnd(8)} boot ${best.total_s.toFixed(2)} s` +
        `  (create ${best.create_s.toFixed(2)} s, step ${best.step_s.toFixed(2)} s:` +
        ` ${(best.cycles / 1e6).toFixed(2)}M cycles at ${mhz.toFixed(2)} MHz)` +
        `  after boot ${afterMhz.toFixed(2)} MHz` +
        `  wasm ${(wasm.length / 1024).toFixed(0)} KB`,
    );
  }
}
if (opts.json) writeFileSync(opts.json, JSON.stringify(results, null, 1) + "\n");
