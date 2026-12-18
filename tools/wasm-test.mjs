#!/usr/bin/env node
// Licensed under the Apache-2.0 license
//
// Runs caliptra-sw's integration tests from a bundle that
// tools/build-test-bundle.sh made, in Node, as the Integration tests page does
// in a browser.
//
// Usage:
//   tools/wasm-test.mjs BUNDLE [-j N] [FILTER...]   Run the tests whose
//                     "suite test" contains every FILTER. With one match,
//                     print its output; with more, only the result of each.
//   tools/wasm-test.mjs --list MODULE               Print a test module's
//                     tests that are not ignored, as JSON.

import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { availableParallelism } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { runTest } from "../www/run-test.js";
import { run } from "../www/wasi.js";

// The exit code of a process that runs one test is its result's index.
const EXIT_CODES = ["passed", "failed", "ignored"];

const load = (file) => new WebAssembly.Module(readFileSync(file));

function list(file) {
  const module = load(file);
  const names = (...args) => {
    let output = "";
    run(module, { args: ["test", "--list", ...args], onOutput: (text) => (output += text) });
    return [...output.matchAll(/^(.*): test$/gm)].map((m) => m[1]);
  };
  const ignored = new Set(names("--ignored"));
  return names().filter((name) => !ignored.has(name));
}

function runOne(dir, bundle, suite, test) {
  const { result, error } = runTest({
    bundle,
    module: load(join(dir, suite.module)),
    test,
    readFirmware: (name) => readFileSync(join(dir, "fw", name)),
    onOutput: (text) => process.stdout.write(text),
  });
  if (error) console.log(error.stack);
  return EXIT_CODES.indexOf(result);
}

// A test blocks its process, so each gets its own.
function runInProcess(dir, suite, test) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [fileURLToPath(import.meta.url), "--one", dir, suite.id, test]);
    let output = "";
    child.stdout.on("data", (d) => (output += d));
    child.stderr.on("data", (d) => (output += d));
    child.on("close", (code) => resolve({ result: EXIT_CODES[code] ?? "failed", output }));
  });
}

const args = process.argv.slice(2);
if (args[0] === "--list" && args.length === 2) {
  console.log(JSON.stringify(list(args[1])));
  process.exit(0);
}
if (!args.length || (args[0].startsWith("-") && args[0] !== "--one")) {
  console.error("usage: wasm-test.mjs BUNDLE [-j N] [FILTER...] | wasm-test.mjs --list MODULE");
  process.exit(2);
}

const one = args[0] === "--one" && args.shift();
const dir = args.shift();
const bundle = JSON.parse(readFileSync(join(dir, "bundle.json"), "utf8"));
if (one) {
  const [id, test] = args;
  process.exit(runOne(dir, bundle, bundle.suites.find((s) => s.id === id), test));
}

const jobs = args[0] === "-j" ? Number(args.splice(0, 2)[1]) : Math.ceil(availableParallelism() / 2);
const queue = bundle.suites
  .flatMap((suite) => suite.tests.map((test) => ({ suite, test })))
  .filter(({ suite, test }) => args.every((word) => `${suite.id} ${test}`.includes(word)));
if (queue.length === 1) {
  process.exit(runOne(dir, bundle, queue[0].suite, queue[0].test));
}

const counts = { passed: 0, failed: 0, ignored: 0 };
await Promise.all(
  Array.from({ length: jobs }, async () => {
    for (let next; (next = queue.shift()); ) {
      const { result, output } = await runInProcess(dir, next.suite, next.test);
      counts[result]++;
      console.log(`${result.toUpperCase()} ${next.suite.id} ${next.test}`);
      if (result === "failed") console.log(output);
    }
  }),
);
console.log(`${counts.passed} passed, ${counts.failed} failed, ${counts.ignored} ignored`);
process.exit(counts.passed && !counts.failed ? 0 : 1);
