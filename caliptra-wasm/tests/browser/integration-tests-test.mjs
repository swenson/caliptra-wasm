#!/usr/bin/env node
// Licensed under the Apache-2.0 license
//
// Test of the Integration tests page, run in a real (headless) browser with
// the bundle that tools/build-test-bundle.sh wrote to www/tests/main.
//
// Runs AES cryptographic mailbox tests, which use the standard firmware, and
// two tests with their own runtime images. Then checks how the page shows a
// failure, that Stop works, the trace, and a link to a test that the build does
// not have.
//
// Usage:
//   node tests/browser/integration-tests-test.mjs [--out DIR]
//
// See harness.mjs for the environment variables that pick the browser, and
// TEST_SITE_DIR, which tests a site that the script wrote with SITE_DIR.

import assert from "node:assert/strict";
import { existsSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { WWW, sleep, withBrowser } from "./harness.mjs";

const RUNTIME = "caliptra-runtime::runtime_integration_tests";
const CRYPTO = "test_cryptographic_mailbox";
// A site of its own has the page as its index.
const PAGE = process.env.TEST_SITE_DIR ? "" : "tests.html";
const MAIN = join(WWW, "tests", "main");
// A copy of the bundle whose tests fail.
const BROKEN = join(WWW, "tests", "browser-test-broken");

const outDir = process.argv[2] === "--out" ? process.argv[3] : null;
if (process.argv.length > 2 && !outDir) {
  console.error("usage: integration-tests-test.mjs [--out DIR]");
  process.exit(2);
}
if (!existsSync(join(MAIN, "bundle.json"))) {
  console.error(`${MAIN} is missing; run tools/build-test-bundle.sh first`);
  process.exit(2);
}

const page = {
  status: `document.getElementById("status").textContent`,
  output: `document.getElementById("output").textContent`,
  facts: `document.getElementById("facts").textContent`,
};

await withBrowser(async (bidi, context, baseUrl, pageErrors) => {
  const get = (expression) => bidi.eval(context, expression);
  const click = (id) => get(`document.getElementById("${id}").click()`);

  async function waitFor(expression, what, seconds = 120) {
    for (const end = Date.now() + seconds * 1000; Date.now() < end; await sleep(100)) {
      if (await get(expression)) return;
    }
    throw new Error(`timed out: ${what}; status "${await get(page.status)}"`);
  }

  async function open(query) {
    const url = `${baseUrl}${PAGE}?${new URLSearchParams(query)}`;
    await bidi.send("browsingContext.navigate", { context, url, wait: "complete" });
    await waitFor(`document.getElementById("suite").options.length > 0`, "the tests to load");
  }

  async function runToEnd() {
    await click("btn-run");
    await waitFor(`/^(Passed|Failed|The )/.test(${page.status})`, "the test to end");
    return get(page.status);
  }

  async function screenshot(name) {
    if (!outDir) return;
    mkdirSync(outDir, { recursive: true });
    const { data } = await bidi.send("browsingContext.captureScreenshot", { context, origin: "document" });
    writeFileSync(join(outDir, `${name}.png`), Buffer.from(data, "base64"));
  }

  for (const [test, firmware] of [
    [`${CRYPTO}::test_aes_gcm_simple`, "caliptra-runtime--"],
    [`${CRYPTO}::test_aes_gcm_edge_cases`, "caliptra-runtime--"],
    [`${CRYPTO}::test_aes_ctr_crypt_1`, "caliptra-runtime--"],
    ["test_boot::test_boot", "caliptra-runtime-test-bin--boot--"],
    ["test_boot::test_persistent_data", "caliptra-runtime-test-bin--persistent_rt--"],
  ]) {
    await open({ suite: RUNTIME, test });
    const status = await runToEnd();
    console.log(`${test}: ${status}`);
    assert.match(status, /^Passed/, await get(page.output));
    assert.ok((await get(page.output)).includes("UART: "), "no UART output");
    assert.ok((await get(page.facts)).includes(firmware), await get(page.facts));
    await screenshot(test.replaceAll("::", "-"));
  }

  await get(`(() => {
    const filter = document.getElementById("filter");
    filter.value = "aes gcm_simple";
    filter.dispatchEvent(new Event("input"));
  })()`);
  assert.equal(await get(`document.getElementById("test").options.length`), 1);
  assert.equal(await get(`new URLSearchParams(location.search).get("test")`), `${CRYPTO}::test_aes_gcm_simple`);

  await click("btn-run");
  await waitFor(`${page.output}.includes("UART: ")`, "output from a running test");
  await click("btn-stop");
  assert.equal(await get(page.status), "Stopped");

  await click("trace");
  assert.match(await runToEnd(), /^Passed/);
  assert.ok(await get(`fetch(document.getElementById("trace-link").href).then((r) => r.text()).then((t) => t.includes("\\npc=0x"))`));
  console.log(`trace: ${await get(`document.getElementById("trace-link").textContent`)}`);

  await open({ suite: RUNTIME, test: "test_boot::no_such_test" });
  assert.match(await get(page.status), /^This build has no test/);

  rmSync(BROKEN, { recursive: true, force: true });
  mkdirSync(BROKEN);
  try {
    const bundle = JSON.parse(readFileSync(join(MAIN, "bundle.json"), "utf8"));
    for (const name of ["fw", ...bundle.suites.map((s) => s.module)]) symlinkSync(join(MAIN, name), join(BROKEN, name));
    bundle.env.CPTRA_ROM_TYPE = "no such ROM";
    writeFileSync(join(BROKEN, "bundle.json"), JSON.stringify(bundle));
    await open({ build: "browser-test-broken", suite: RUNTIME, test: "test_boot::test_boot" });
    assert.match(await runToEnd(), /^Failed/);
    assert.match(await get(`document.getElementById("panic-message").textContent`), /no such ROM/);
    const { repo, rev } = bundle.source;
    const link = await get(`document.querySelector("#panic-at a").href`);
    assert.ok(link.startsWith(`https://github.com/${repo}/blob/${rev}/builder/src/firmware.rs#L`), link);
    const stack = await get(`document.getElementById("stack").textContent`);
    assert.match(stack, /runtime_integration_tests::test_boot::test_boot/);
    console.log(`a failed test: ${link}\n${stack}`);
    await screenshot("failure");
  } finally {
    rmSync(BROKEN, { recursive: true, force: true });
  }

  assert.deepEqual(pageErrors, []);
});
console.log("PASS");
process.exit(0);
