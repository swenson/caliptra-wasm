// Licensed under the Apache-2.0 license
//
// The Integration tests page. It runs caliptra-sw's integration tests, built
// for WebAssembly by tools/build-test-bundle.sh into tests/<build>/.
//
// `?build=`, `?suite=` and `?test=` choose a test, so CI can link to one.
// tools/test-links.py makes such links. The page's scripts are the site's own;
// a build has only data and a WebAssembly module that can reach nothing but its
// own files.

const $ = (id) => document.getElementById(id);
const params = new URLSearchParams(location.search);
const build = params.get("build") ?? "main";

let bundle;
let base;
let worker = null;
let traceUrl = null;

const suite = () => bundle.suites.find((s) => s.id === $("suite").value);

function setStatus(kind, text) {
  $("status").className = `status ${kind}`;
  $("status").textContent = text;
}

// "test_boot::test_fw_version" goes in the group "test_boot".
function showTests(selected) {
  const words = $("filter").value.toLowerCase().split(/\s+/).filter(Boolean);
  const groups = new Map();
  for (const test of suite().tests) {
    if (!words.every((w) => test.toLowerCase().includes(w))) continue;
    const at = test.lastIndexOf("::");
    const group = at < 0 ? suite().id : test.slice(0, at);
    if (!groups.has(group)) groups.set(group, []);
    groups.get(group).push(new Option(test.slice(at < 0 ? 0 : at + 2), test));
  }
  $("test").replaceChildren(
    ...[...groups].map(([label, options]) => {
      const group = document.createElement("optgroup");
      group.label = label;
      group.append(...options);
      return group;
    }),
  );
  const count = $("test").options.length;
  $("count").textContent = `${count} of ${suite().tests.length} tests`;
  if (selected !== undefined) $("test").value = selected;
  if ($("test").selectedIndex < 0 && count) $("test").selectedIndex = 0;
  testChanged();
}

function testChanged() {
  $("btn-run").disabled = worker !== null || !$("test").value;
  if (!$("test").value) return;
  const url = new URL(location.href);
  url.search = new URLSearchParams({ build, suite: $("suite").value, test: $("test").value });
  history.replaceState(null, "", url);
}

function finish(kind, text) {
  worker.terminate();
  worker = null;
  setStatus(kind, text);
  $("btn-stop").disabled = true;
  testChanged();
}

// Shows where a failed test panicked. `output` is all that the test wrote.
function showFailure(output, stack) {
  const panic = output.match(/panicked at (\S+?):(\d+):\d+:\n([^]*?)(?:\nnote: |$)/);
  $("failure").hidden = !panic && !stack.length;
  $("panic-message").textContent = panic ? panic[3].trim() : "";
  $("panic-at").replaceChildren();
  if (panic) {
    const [, file, line] = panic;
    const { repo, rev } = bundle.source;
    const at = document.createElement(/^[/<]/.test(file) ? "span" : "a");
    at.textContent = `${file}:${line}`;
    if (at.href !== undefined) at.href = `https://github.com/${repo}/blob/${rev}/${file}#L${line}`;
    $("panic-at").append(at);
  }
  $("stack").textContent = stack.join("\n");
}

function runTest() {
  const started = performance.now();
  const seconds = () => `${((performance.now() - started) / 1000).toFixed(1)} s`;
  const pane = $("output");
  pane.textContent = "";
  let output = "";
  let shownLength = 0;
  let frame = 0;
  const show = () => {
    frame = 0;
    const atEnd = pane.scrollHeight - pane.scrollTop - pane.clientHeight < 40;
    pane.append(output.slice(shownLength));
    shownLength = output.length;
    if (atEnd) pane.scrollTop = pane.scrollHeight;
  };
  $("failure").hidden = true;
  $("facts").textContent = "";
  $("trace-link").hidden = true;
  URL.revokeObjectURL(traceUrl);
  setStatus("running", "Running");

  worker = new Worker("test-worker.js", { type: "module" });
  worker.onerror = (e) => finish("status-err", `The test could not run: ${e.message || "the worker did not load"}`);
  worker.onmessage = ({ data: { output: text, done, error } }) => {
    if (text !== undefined) {
      output += text;
      // A test can write thousands of times a second.
      frame ||= requestAnimationFrame(show);
      return;
    }
    show();
    if (error) return finish("status-err", `The test could not run: ${error}`);
    const [kind, summary] = {
      passed: ["passed", `Passed in ${seconds()}`],
      failed: ["status-err", `Failed in ${seconds()}`],
      ignored: ["status-warn", "The test harness skips this test on WebAssembly"],
    }[done.result];
    finish(kind, summary);
    if (done.result === "failed") showFailure(output, done.stack);
    if (done.firmware.length) $("facts").textContent = `Firmware loaded: ${done.firmware.join(", ")}`;
    if (done.trace) {
      traceUrl = URL.createObjectURL(done.trace);
      $("trace-link").href = traceUrl;
      $("trace-link").textContent = `Download the trace (${Math.ceil(done.trace.size / 1e6)} MB)`;
      $("trace-link").hidden = false;
    }
  };
  worker.postMessage({ base, bundle, suite: suite(), test: $("test").value, trace: $("trace").checked });
  $("btn-run").disabled = true;
  $("btn-stop").disabled = false;
}

async function load() {
  // Only a directory of this site.
  if (!/^\w[\w.-]*$/.test(build)) throw new Error(`"${build}" is not a build name`);
  base = new URL(`tests/${build}/`, location.href).href;
  const response = await fetch(new URL("bundle.json", base));
  if (!response.ok) throw new Error(`there is no build "${build}" here (HTTP ${response.status})`);
  bundle = await response.json();

  const { repo, rev, dirty } = bundle.source;
  const link = document.createElement("a");
  link.href = `https://github.com/${repo}/commit/${rev}`;
  link.textContent = `${repo}@${rev.slice(0, 8)}`;
  // What tells this bundle from the commit's other ones.
  const variant = [
    ...(bundle.features?.length ? [`features ${bundle.features.join(",")}`] : []),
    ...Object.entries(bundle.env)
      .filter(([name]) => !["CALIPTRA_PREBUILT_FW_DIR", "CALIPTRA_IMAGE_NO_GIT_REVISION"].includes(name))
      .map(([name, value]) => `${name}=${value}`),
  ];
  $("build-info").replaceChildren(
    `Build ${build}: `, link, dirty ? ", with local changes" : "", ...variant.map((v) => `, ${v}`));

  $("suite").replaceChildren(...bundle.suites.map((s) => new Option(`${s.id} (${s.tests.length})`, s.id)));
  const wantedSuite = params.get("suite");
  const wantedTest = params.get("test");
  if (bundle.suites.some((s) => s.id === wantedSuite)) $("suite").value = wantedSuite;
  const missing = wantedTest && !suite().tests.includes(wantedTest);
  showTests(wantedTest ?? undefined);
  if (missing) setStatus("status-warn", `This build has no test ${wantedTest} in ${wantedSuite}`);

  $("suite").addEventListener("change", () => showTests());
  $("filter").addEventListener("input", () => showTests($("test").value));
  $("test").addEventListener("change", testChanged);
  $("btn-run").addEventListener("click", runTest);
  $("btn-stop").addEventListener("click", () => finish("stopped", "Stopped"));
}

load().catch((e) => {
  $("build-info").textContent = "";
  setStatus("status-err", `The tests did not load: ${e.message}`);
});
