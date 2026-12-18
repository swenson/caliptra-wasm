#!/bin/bash
# Licensed under the Apache-2.0 license
#
# Build a caliptra-sw checkout's integration tests for WebAssembly, for the
# Integration tests page (www/tests.html).
#
# Writes www/tests/<name>/:
#   <suite>.wasm   a test binary: what `cargo test` builds for the host, built
#                  for wasm32-wasip1 instead
#   fw/            the ROM, FMC and runtime ELF files that the tests load
#   bundle.json    the suites, their tests, and the caliptra-sw commit
#
# The checkout must build for wasm32 (see "Integration tests" in README.md).
#
# Usage: tools/build-test-bundle.sh CALIPTRA_SW_DIR [NAME]
#   NAME is the build's name in the page's address (default: main).
#
# Environment:
#   SUITES                    Space-separated package:test-target pairs
#                             (default: all that run the hardware model,
#                             except hw-model's multi_version_tests, which
#                             download released firmware).
#   CALIPTRA_PREBUILT_FW_DIR  Firmware ELF files that were already built with
#                             `cargo run -p caliptra-builder -- --all_elfs DIR`,
#                             as CI does. Built here if unset, in several
#                             minutes.
#   FEATURES                  Cargo features to build the tests with,
#                             separated by commas or spaces, such as
#                             "slow_tests,itrng". Each goes to the suites'
#                             packages that have it.
#   CALIPTRA_HW_REV, CPTRA_CI_ROM_VERSION, CPTRA_ROM_TYPE,
#   FIPS_TEST_ROM_EXP_VERSION
#                             As for `cargo test` in caliptra-sw. The tests see
#                             the same values in the browser. The firmware
#                             must be built with the same CALIPTRA_HW_REV.
#
# A bundle is one variant of the tests: one set of features and one value of
# each variable above. Give each variant of a commit its own NAME.
#   SITE_DIR                  Write a site of its own here, for hosting a build
#                             somewhere else: the page as index.html and the
#                             build in tests/<name>/. Builds with different
#                             names can share the directory.
#   WASI_CACHE_DIR            Where wasi-sdk and OpenSSL are kept between
#                             builds (default: ~/.cache/caliptra-wasm/wasi).
set -euo pipefail

if [ $# -lt 1 ] || [ $# -gt 2 ]; then
    echo "usage: $0 CALIPTRA_SW_DIR [NAME]" >&2
    exit 2
fi
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SW_DIR="$(cd "$1" && pwd)"
NAME="${2:-main}"
if ! [[ "$NAME" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]*$ ]]; then
    echo "ERROR: $NAME is not a build name (letters, digits, '_', '.', '-')" >&2
    exit 2
fi
if [ -n "${SITE_DIR:-}" ]; then
    mkdir -p "$SITE_DIR"
    SITE_DIR="$(cd "$SITE_DIR" && pwd)"
fi
OUT="${SITE_DIR:-$REPO_DIR/www}/tests/$NAME"
CACHE="${WASI_CACHE_DIR:-$HOME/.cache/caliptra-wasm/wasi}"
SUITES="${SUITES:-
    caliptra-runtime:runtime_integration_tests
    caliptra-rom:rom_integration_tests
    caliptra-fmc:fmc_integration_tests
    caliptra-drivers:drivers_integration_tests
    caliptra-hw-model:model_tests
    caliptra-test:caliptra_integration_tests
    caliptra-test:fips_test_suite}"
TARGET=wasm32-wasip1

WASI_SDK_VERSION=35
WASI_SDK_SHA256=92848e3c1e3ba924d88489232ab916af7e7ff143ae9dd5f0e437ee0ba4e88d72
WASI_SDK="$CACHE/wasi-sdk-$WASI_SDK_VERSION.0-x86_64-linux"

# The C compiler for OpenSSL, which the tests check Caliptra's crypto against.
if [ ! -d "$WASI_SDK" ]; then
    echo "=== wasi-sdk $WASI_SDK_VERSION ==="
    mkdir -p "$CACHE"
    tarball="$(mktemp -p "$CACHE")"
    curl -fsSL -o "$tarball" "https://github.com/WebAssembly/wasi-sdk/releases/download/wasi-sdk-$WASI_SDK_VERSION/$(basename "$WASI_SDK").tar.gz"
    echo "$WASI_SDK_SHA256  $tarball" | sha256sum -c -
    unpacked="$(mktemp -d -p "$CACHE")"
    tar xzf "$tarball" -C "$unpacked"
    mv "$unpacked/$(basename "$WASI_SDK")" "$WASI_SDK"
    rm -r "$tarball" "$unpacked"
fi

cd "$SW_DIR"
rustup target add "$TARGET" >/dev/null

if [ -z "${CALIPTRA_PREBUILT_FW_DIR:-}" ]; then
    echo "=== Firmware ==="
    CALIPTRA_PREBUILT_FW_DIR="$SW_DIR/target/wasm-test-firmware"
    mkdir -p "$CALIPTRA_PREBUILT_FW_DIR"
    cargo run -p caliptra-builder -- --all_elfs "$CALIPTRA_PREBUILT_FW_DIR"
fi

# OpenSSL from the crate that the checkout's Cargo.lock names. The crate's own
# build script does not know wasm32-wasip1; these are its options for
# wasm32-wasi.
OPENSSL_SRC="$(cargo metadata --format-version 1 --locked | python3 -c '
import json, os, sys
print(next(os.path.dirname(p["manifest_path"]) for p in json.load(sys.stdin)["packages"]
           if p["name"] == "openssl-src"))')"
OPENSSL="$CACHE/$(basename "$OPENSSL_SRC")-sdk$WASI_SDK_VERSION"
if [ ! -d "$OPENSSL" ]; then
    echo "=== OpenSSL ==="
    work="$(mktemp -d -p "$CACHE")"
    cp -r "$OPENSSL_SRC/openssl/." "$work"
    (cd "$work"
        export CC="$WASI_SDK/bin/clang --target=$TARGET" AR="$WASI_SDK/bin/llvm-ar" RANLIB="$WASI_SDK/bin/llvm-ranlib"
        ./Configure gcc -O2 no-shared no-module no-ssl3 no-tests no-apps no-docs \
            no-comp no-zlib no-engine no-async no-ui-console no-sock no-threads \
            no-asm no-afalgeng -DOPENSSL_NO_AFALGENG=1 -DNO_SYSLOG -DNO_CHMOD \
            -D_WASI_EMULATED_SIGNAL -D_WASI_EMULATED_PROCESS_CLOCKS \
            -D_WASI_EMULATED_MMAN -D_WASI_EMULATED_GETPID
        make -j"$(nproc)" build_libs) >"$work.log" 2>&1 || { tail -50 "$work.log" >&2; exit 1; }
    mkdir "$work/lib"
    mv "$work"/lib{crypto,ssl}.a "$work/lib/"
    # Only these from the SDK: its libc is not the one that Rust links.
    cp "$WASI_SDK/share/wasi-sysroot/lib/$TARGET"/libwasi-emulated-{signal,process-clocks,mman,getpid}.a "$work/lib/"
    mv "$work" "$OPENSSL"
    rm "$work.log"
fi

export CC_wasm32_wasip1="$WASI_SDK/bin/clang" AR_wasm32_wasip1="$WASI_SDK/bin/llvm-ar"
export OPENSSL_NO_VENDOR=1 OPENSSL_STATIC=1
export WASM32_WASIP1_OPENSSL_LIB_DIR="$OPENSSL/lib" WASM32_WASIP1_OPENSSL_INCLUDE_DIR="$OPENSSL/include"
# The emulator's ML-DSA overflows the default 1 MiB stack. `cargo test` also
# links the ROM and FMC, which are not run, for the test's target; they use
# symbols that only their RISC-V builds define.
export CARGO_TARGET_WASM32_WASIP1_RUSTFLAGS="-L native=$OPENSSL/lib
    -l static=wasi-emulated-signal -l static=wasi-emulated-process-clocks
    -l static=wasi-emulated-mman -l static=wasi-emulated-getpid
    -C link-arg=-zstack-size=67108864 -C link-arg=--unresolved-symbols=ignore-all"
CARGO_TARGET_WASM32_WASIP1_RUSTFLAGS="$(echo $CARGO_TARGET_WASM32_WASIP1_RUSTFLAGS)"

# The features that each suite's package has, of those asked for.
FEATURES="$(echo "${FEATURES:-}" | tr ',' ' ')"
package_features="$(cargo metadata --format-version 1 --locked --no-deps | SUITES="$SUITES" FEATURES="$FEATURES" python3 -c '
import json, os, sys
has = {p["name"]: set(p["features"]) for p in json.load(sys.stdin)["packages"]}
wanted = os.environ["FEATURES"].split()
packages = sorted({s.split(":")[0] for s in os.environ["SUITES"].split()})
for feature in wanted:
    if not any(feature in has[p] for p in packages):
        sys.exit(f"ERROR: none of {packages} has the feature {feature}")
for p in packages:
    print(p, ",".join(f for f in wanted if f in has[p]))')"

rm -rf "$OUT"
mkdir -p "$OUT/fw"

# The patch for cfi-shim changes Cargo.lock.
lock="$(mktemp)"
cp Cargo.lock "$lock"
trap 'cp "$lock" "$SW_DIR/Cargo.lock"; rm "$lock"' EXIT
for suite in $SUITES; do
    package="${suite%%:*}" target="${suite##*:}"
    features="$(echo "$package_features" | awk -v p="$package" '$1 == p { print $2 }')"
    echo "=== $package $target${features:+ ($features)} ==="
    module="$(cargo test --target "$TARGET" -p "$package" --test "$target" --no-run --features "$features" \
        --config "patch.'https://github.com/chipsalliance/caliptra-cfi.git'.caliptra-cfi-lib.path='$REPO_DIR/cfi-shim'" \
        --config profile.test.opt-level=2 --config profile.test.debug=false \
        --message-format json-render-diagnostics |
        python3 -c '
import json, sys
print([m["executable"] for m in map(json.loads, sys.stdin)
       if m["reason"] == "compiler-artifact" and m["target"]["kind"] == ["test"]][0])')"
    cp "$module" "$OUT/$target.wasm"
done

# The symbols stay; the builder looks one up in the ROM.
for elf in "$CALIPTRA_PREBUILT_FW_DIR"/*.elf; do
    "$WASI_SDK/bin/llvm-strip" --strip-debug -o "$OUT/fw/$(basename "$elf")" "$elf"
done

# The commit and state of the checkout, without the Cargo.lock patch.
cp "$lock" Cargo.lock
SUITES="$SUITES" FEATURES="$FEATURES" OUT="$OUT" REPO_DIR="$REPO_DIR" python3 - <<'EOF'
import json, os, re, subprocess

def run(*cmd):
    return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout.strip()

out = os.environ["OUT"]
suites = []
for suite in os.environ["SUITES"].split():
    package, target = suite.split(":")
    module = f"{target}.wasm"
    tests = json.loads(run("node", f"{os.environ['REPO_DIR']}/tools/wasm-test.mjs", "--list", f"{out}/{module}"))
    # The ID that cargo-nextest gives the test binary.
    suites.append({"id": f"{package}::{target}", "module": module, "tests": tests})
    print(f"{package}::{target}: {len(tests)} tests")

env = {
    "CALIPTRA_PREBUILT_FW_DIR": "/fw",
    # There is no git to ask in the browser.
    "CALIPTRA_IMAGE_NO_GIT_REVISION": "1",
}
for name in ["CALIPTRA_HW_REV", "CPTRA_CI_ROM_VERSION", "CPTRA_ROM_TYPE", "FIPS_TEST_ROM_EXP_VERSION"]:
    if name in os.environ:
        env[name] = os.environ[name]

repo = os.environ.get("GITHUB_REPOSITORY")
if not repo:
    match = re.search(r"github\.com[:/](.+?)(?:\.git)?$", run("git", "remote", "get-url", "origin"))
    repo = match[1] if match else "chipsalliance/caliptra-sw"

with open(f"{out}/bundle.json", "w") as f:
    json.dump({
        # google-github-actions/auth leaves its credentials file in the checkout.
        "source": {"repo": repo, "rev": run("git", "rev-parse", "HEAD"),
                   "dirty": bool(run("git", "status", "--porcelain", "--", ".", ":(exclude)gha-creds-*.json"))},
        "features": os.environ["FEATURES"].split(),
        "env": env,
        "firmware": sorted(os.listdir(f"{out}/fw")),
        "suites": suites,
    }, f, indent=1)
    f.write("\n")
EOF

if [ -n "${SITE_DIR:-}" ]; then
    "$REPO_DIR/tools/write-test-page.sh" "$SITE_DIR"
fi
du -sh "$OUT"
