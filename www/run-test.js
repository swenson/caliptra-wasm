// Licensed under the Apache-2.0 license
//
// Runs one caliptra-sw integration test from a bundle that
// tools/build-test-bundle.sh made. Used by test-worker.js in the browser and
// by tools/wasm-test.mjs in Node.

import { MemoryFiles, run } from "./wasi.js";

const TRACE_PATH = "/trace.txt";

// `bundle` is the parsed bundle.json, `module` the suite's compiled module, and
// `readFirmware(name)` returns the bytes of a file in the bundle's fw/.
//
// Returns `result` ("passed", "failed" or "ignored"), `error`, the trap that
// ended a test that panicked, `firmware`, the names of the files that the test
// read, and `trace`, the instruction trace's bytes if `trace` is set.
export function runTest({ bundle, module, test, readFirmware, trace = false, onOutput }) {
  const firmware = [];
  const files = new MemoryFiles();
  for (const name of bundle.firmware) {
    files.addLazy(`${bundle.env.CALIPTRA_PREBUILT_FW_DIR}/${name}`, () => {
      firmware.push(name);
      return readFirmware(name);
    });
  }
  let tail = "";
  const { code, error } = run(module, {
    args: ["test", "--exact", test, "--nocapture"],
    env: trace ? { ...bundle.env, CPTRA_TRACE_PATH: TRACE_PATH } : bundle.env,
    files,
    onOutput: (text) => {
      tail = (tail + text).slice(-1000);
      onOutput(text);
    },
  });
  // The harness also exits with 0 if it ignored the test or has none by that
  // name.
  const summary = tail.match(/test result: ok\. (\d+) passed; 0 failed; (\d+) ignored/);
  let result = "failed";
  if (code === 0 && summary?.[1] === "1") result = "passed";
  else if (code === 0 && summary?.[2] === "1") result = "ignored";
  const traceFile = files.open(TRACE_PATH);
  return { result, error, firmware, trace: traceFile?.data.subarray(0, traceFile.size) };
}
