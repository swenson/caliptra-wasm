#!/usr/bin/env python3
# Licensed under the Apache-2.0 license
"""Generate the layouts of the mailbox commands' requests and responses.

Reads the message structs from caliptra-sw's api/src/mailbox.rs, then builds
and runs a small program against that release's caliptra-api so that the
compiler gives the sizes and offsets. tests/mailbox-commands-test.mjs compares
the emulator page's request forms with the result.

With --mcu-sw it does the same for the MCU mailbox's commands, from
caliptra-mcu-sw's common/mcu-mbox/src/messages.rs (mcu-mailbox-layouts.json).

The output maps a command name to its `id` and its request's `size` and
`fields`, both including the 4-byte checksum header:

    {"CM_KEY_GEN": {"id": 1129139015, "size": 12, "fields": [["hdr.chksum", 0, 4, "u32"], ...]}}

Each field is [name, offset, size, kind]. The fields of a nested struct are
listed separately, as "outer.inner". `kind` is "u8", "u16", "u32", "u32[]" or
"bytes". Commands whose request has no struct are left out.

--responses writes the same for the responses, which the emulator page decodes
with it. Commands that return only the header are left out.

Usage:
    ./tools/build-mailbox-layouts.py --release-dir versions/2.1 \\
        --caliptra-sw PATH [--mcu-sw PATH] -o OUTPUT --responses OUTPUT
"""

import argparse
import json
import os
import re
import shutil
import subprocess

INTS = ("u8", "u16", "u32")


# The responses of the commands that have no `Request` impl, or whose impl names
# another command's response. Commands that a release lacks are ignored.
RESPONSES = {
    "AUTHORIZE_AND_STASH": "AuthorizeAndStashResp",
    "CAPABILITIES": "CapabilitiesResp",
    "CERTIFY_KEY_EXTENDED": "CertifyKeyExtendedResp",
    "CM_STATUS": "CmStatusResp",
    "DPE_GET_TAGGED_TCI": "GetTaggedTciResp",
    "FW_INFO": "FwInfoResp",
    "GET_IDEV_CERT": "GetIdevCertResp",
    "GET_IDEV_ECC384_CERT": "GetIdevCertResp",
    "GET_IDEV_ECC384_INFO": "GetIdevEcc384InfoResp",
    "GET_IDEV_INFO": "GetIdevInfoResp",
    "GET_IDEV_MLDSA87_CERT": "GetIdevCertResp",
    "GET_IDEV_MLDSA87_INFO": "GetIdevMldsa87InfoResp",
    "GET_MCU_FW_SIZE": "GetMcuFwSizeResp",
    "GET_PCR_LOG": "GetPcrLogResp",
    "GET_PQ_CERT": "GetPqCertResp",
    "INVOKE_DPE": "InvokeDpeResp",
    "VERSION": "FipsVersionResp",
}


def strip_comments(text):
    return re.sub(r"//[^\n]*", "", text)


def parse_structs(text):
    """Map struct name -> [(field, type)], or the inner type of a newtype."""
    structs = {}
    for name, body in re.findall(r"pub struct (\w+)\s*\{(.*?)\n\s*\}", text, re.S):
        structs[name] = re.findall(r"pub (\w+):\s*([^,]+?)\s*(?:,|$)", body)
    for name, inner in re.findall(r"pub struct (\w+)\((?:pub )?([^;]+?)\);", text):
        structs[name] = inner
    # `bitflags! { pub struct Flags: u32 { ... } }`
    for name, inner in re.findall(r"pub struct (\w+)\s*:\s*(u\d+)\s*\{", text):
        structs[name] = inner
    for name, target in re.findall(r"pub type (\w+) = (\w+);", text):
        if target in structs:
            structs[name] = structs[target]
    return structs


def parse_requests(text):
    """Map command name -> request struct name, from the `Request` impls."""
    impls = r"impl Request for (\w+) \{\s*const ID: CommandId = CommandId::(\w+);"
    return {cmd: struct for struct, cmd in re.findall(impls, text)}


def parse_responses(text):
    """Map command name -> response struct name."""
    impls = r"const ID: CommandId = CommandId::(\w+);\s*type Resp = (\w+);"
    commands = re.findall(r"pub const (\w+): Self = Self\(", text)
    return dict(re.findall(impls, text)) | {c: s for c, s in RESPONSES.items() if c in commands}


def parse_enum_requests(text):
    """Map command name -> request struct name, from the MailboxReq enum."""
    enum = re.search(r"pub enum MailboxReq \{(.*?)\n\}", text, re.S)
    if not enum:
        raise SystemExit("error: no `enum MailboxReq` in mailbox.rs")
    variants = dict(re.findall(r"(\w+)\((\w+)\),", enum[1]))
    return {
        cmd: variants[variant]
        for variant, cmd in re.findall(r"MailboxReq::(\w+)\(_\) => \{?\s*CommandId::(\w+)", text)
    }


def leaves(structs, struct, prefix=""):
    """Yield (name, offset expression, size expression, kind) for each field."""
    if isinstance(structs[struct], str):
        # A newtype around another message: list that message's fields.
        yield from leaves(structs, structs[struct], prefix)
        return
    for field, ty in structs[struct]:
        offset = f"offset_of!({struct}, {field})"
        size = f"field_size(|s: &{struct}| &s.{field})"
        inner = structs.get(ty)
        if isinstance(inner, list):
            for name, off, sz, kind in leaves(structs, ty, f"{prefix}{field}."):
                yield name, f"{offset} + {off}", sz, kind
            continue
        base = inner or ty
        kind = "u32[]" if re.match(r"\[u32;", base) else "bytes"
        yield prefix + field, offset, size, base if base in INTS else kind


def rust_source(module, structs, requests):
    lines = [
        f"use {module}::*;",
        "use std::mem::{offset_of, size_of};",
        "fn field_size<T, F>(_: fn(&T) -> &F) -> usize { size_of::<F>() }",
        "fn main() {",
    ]
    for cmd, struct in sorted(requests.items()):
        lines.append(f'println!("{cmd} {{}} {{}}", u32::from(CommandId::{cmd}), size_of::<{struct}>());')
        for name, offset, size, kind in leaves(structs, struct):
            lines.append(f'println!("{cmd} {name} {{}} {{}} {kind}", {offset}, {size});')
    lines.append("}")
    return "\n".join(lines) + "\n"


def run_layout_program(release_dir, crate_name, pinned_dep, source):
    """Build `source` with a dependency on `crate_name`, from the repository
    and rev of the release's `pinned_dep`, and return its output."""
    with open(os.path.join(release_dir, "Cargo.toml")) as f:
        manifest = f.read()
    dep = re.search(rf'^{pinned_dep} = \{{ (git = "[^"]+", rev = "[^"]+")', manifest, re.M)
    if not dep:
        raise SystemExit(f"error: no {pinned_dep} dependency in {release_dir}/Cargo.toml")
    patches = "".join(re.findall(r"^\[patch\..*?(?=^\[|\Z)", manifest, re.M | re.S))
    patches = patches.replace('path = "', f'path = "{os.path.abspath(release_dir)}/')
    # Under the release directory, so that its toolchain is used.
    crate = os.path.join(release_dir, "target", "mailbox-layouts")
    os.makedirs(os.path.join(crate, "src"), exist_ok=True)
    with open(os.path.join(crate, "Cargo.toml"), "w") as f:
        f.write(
            '[package]\nname = "mailbox-layouts"\nversion = "0.1.0"\nedition = "2021"\n\n'
            f"[workspace]\n\n[dependencies]\n{crate_name} = {{ {dep[1]} }}\n\n{patches}"
        )
    with open(os.path.join(crate, "src", "main.rs"), "w") as f:
        f.write(source)
    lock = os.path.join(release_dir, "Cargo.lock")
    if os.path.exists(lock):
        shutil.copy(lock, os.path.join(crate, "Cargo.lock"))
    return subprocess.run(
        ["cargo", "run", "--quiet"], cwd=crate, check=True, stdout=subprocess.PIPE, text=True
    ).stdout


def layouts(output):
    out = {}
    for line in output.splitlines():
        parts = line.split()
        if len(parts) == 3:
            out[parts[0]] = {"id": int(parts[1]), "size": int(parts[2]), "fields": []}
        else:
            cmd, name, offset, size, kind = parts
            out[cmd]["fields"].append([name, int(offset), int(size), kind])
    # The fields must cover the whole struct; a gap is a field that the parser
    # missed or padding that the page has to send.
    for cmd, layout in out.items():
        end = 0
        for name, offset, size, _ in layout["fields"]:
            if offset != end:
                raise SystemExit(f"error: {cmd} has a gap before {name} ({end} to {offset})")
            end = offset + size
        if end != layout["size"]:
            raise SystemExit(f"error: {cmd}'s fields end at {end}, but it is {layout['size']} bytes")
    return out


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--release-dir", required=True, help="the release's build directory, e.g. versions/2.1")
    p.add_argument("--caliptra-sw", required=True, help="caliptra-sw checkout (repository root)")
    p.add_argument("--mcu-sw", help="caliptra-mcu-sw checkout (repository root), for the MCU mailbox")
    p.add_argument("-o", "--output", required=True, help="output JSON path for the requests")
    p.add_argument("--responses", required=True, help="output JSON path for the responses")
    args = p.parse_args()

    def read(*path):
        with open(os.path.join(*path)) as f:
            return strip_comments(f.read())

    text = read(args.caliptra_sw, "api", "src", "mailbox.rs")
    structs = parse_structs(text)
    if args.mcu_sw:
        # MCU requests contain caliptra-sw's structs.
        text = read(args.mcu_sw, "common", "mcu-mbox", "src", "messages.rs")
        structs |= parse_structs(text)
        requests = parse_requests(text)
        crate = ("caliptra-mcu-mbox-common", "mcu-hw-model")
        module = "caliptra_mcu_mbox_common::messages"
    else:
        requests = parse_enum_requests(text) | parse_requests(text)
        crate = ("caliptra-api", "caliptra-api")
        module = "caliptra_api::mailbox"
    responses = parse_responses(text)
    unknown = sorted({s for s in [*requests.values(), *responses.values()] if s not in structs})
    if unknown:
        raise SystemExit(f"error: no definition found for {', '.join(unknown)}")
    # A request struct without fields (FIRMWARE_VERIFY's) stands for a bare image.
    requests = {c: s for c, s in requests.items() if structs[s]}
    for messages, path in (requests, args.output), (responses, args.responses):
        result = layouts(run_layout_program(args.release_dir, *crate, rust_source(module, structs, messages)))
        if messages is responses:
            result = {c: l for c, l in result.items() if l["size"] > 8}
        with open(path, "w") as f:
            f.write("{\n")
            f.write(",\n".join(f" {json.dumps(c)}: {json.dumps(l)}" for c, l in sorted(result.items())))
            f.write("\n}\n")
        print(f"Wrote {path} ({len(result)} commands)")


if __name__ == "__main__":
    main()
