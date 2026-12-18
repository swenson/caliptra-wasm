// Licensed under the Apache-2.0 license
//
// Runs one caliptra-sw integration test for tests-page.js. The test drives the
// emulator in a blocking loop, so it needs a worker of its own.
//
// Takes `{ base, bundle, suite, test, trace }`, where `base` is the bundle's
// URL. Posts `{ output }` as the test writes, then
// `{ done: { result, stack, firmware, trace } }` or `{ error }`.

import { runTest } from "./run-test.js";

// Blocks until the file is here, as reading a file does in the test.
function fetchSync(url) {
  const request = new XMLHttpRequest();
  request.open("GET", url, false);
  request.responseType = "arraybuffer";
  request.send();
  if (request.status !== 200) throw new Error(`${url}: HTTP ${request.status}`);
  return new Uint8Array(request.response);
}

// The Rust functions in a trap's stack trace, innermost first, without the
// standard library's.
function rustFrames(stack) {
  return [...stack.matchAll(/_ZN[\w$.]+?17h[0-9a-f]{16}E/g)]
    .map(([symbol]) => {
      const parts = [];
      for (let at = 3; /\d/.test(symbol[at]); ) {
        const length = parseInt(symbol.slice(at), 10);
        at += String(length).length;
        parts.push(symbol.slice(at, at + length));
        at += length;
      }
      return parts
        .slice(0, -1)
        .join("::")
        .replace(/\$LT\$/g, "<")
        .replace(/\$GT\$/g, ">")
        .replace(/\$RF\$/g, "&")
        .replace(/\$C\$/g, ",")
        .replace(/\$u20\$/g, " ")
        .replace(/\$u7b\$/g, "{")
        .replace(/\$u7d\$/g, "}")
        .replace(/\.\./g, "::")
        .replace(/^_</, "<");
    })
    .filter((name) => !/^<?(std|core|alloc|test|panic_abort)::/.test(name));
}

self.onmessage = async ({ data: { base, bundle, suite, test, trace } }) => {
  try {
    // Not compileStreaming, which needs the host to call the file
    // application/wasm.
    const response = await fetch(new URL(suite.module, base));
    if (!response.ok) throw new Error(`${response.url}: HTTP ${response.status}`);
    const { result, error, firmware, trace: traceBytes } = runTest({
      bundle,
      module: await WebAssembly.compile(await response.arrayBuffer()),
      test,
      trace,
      readFirmware: (name) => fetchSync(new URL(`fw/${name}`, base)),
      onOutput: (output) => self.postMessage({ output }),
    });
    self.postMessage({
      done: {
        result,
        stack: error ? rustFrames(error.stack) : [],
        firmware,
        trace: traceBytes && new Blob([traceBytes]),
      },
    });
  } catch (e) {
    self.postMessage({ error: e.message });
  }
};
