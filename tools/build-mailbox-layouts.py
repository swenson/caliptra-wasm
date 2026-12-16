#!/usr/bin/env python3
# Licensed under the Apache-2.0 license
"""Generate mailbox-layouts.json: the request layout of each mailbox command.

Reads the request structs from caliptra-sw's api/src/mailbox.rs, then builds
and runs a small program against that release's caliptra-api so that the
compiler gives the sizes and offsets. tests/mailbox-commands-test.mjs compares
the emulator page's request forms with the result.

The output maps a command name to its request's `size` and `fields`, both
including the 4-byte checksum header:

    {"CM_KEY_GEN": {"size": 12, "fields": [["hdr.chksum", 0, 4, "u32"], ...]}}

Each field is [name, offset, size, kind]. The fields of a nested struct are
listed separately, as "outer.inner". `kind` is "u8", "u16", "u32" or "bytes".
Commands whose request has no struct are left out.

Usage:
    ./tools/build-mailbox-layouts.py --release-dir versions/2.1 \\
        --caliptra-sw PATH -o OUTPUT
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys

INTS = ("u8", "u16", "u32")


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
    """Map command name -> request struct name."""
    out = {}
    for struct, cmd in re.findall(
        r"impl Request for (\w+) \{\s*const ID: CommandId = CommandId::(\w+);", text
    ):
        out[cmd] = struct
    # Requests without a `Request` impl appear in the MailboxReq enum.
    enum = re.search(r"pub enum MailboxReq \{(.*?)\n\}", text, re.S)
    if not enum:
        raise SystemExit("error: no `enum MailboxReq` in mailbox.rs")
    variants = dict(re.findall(r"(\w+)\((\w+)\),", enum[1]))
    for variant, cmd in re.findall(r"MailboxReq::(\w+)\(_\) => \{?\s*CommandId::(\w+)", text):
        out.setdefault(cmd, variants[variant])
    return out


def leaves(structs, struct, prefix=""):
    """Yield (name, offset expression, size expression, kind) for each field."""
    for field, ty in structs[struct]:
        offset = f"offset_of!({struct}, {field})"
        size = f"field_size(|s: &{struct}| &s.{field})"
        inner = structs.get(ty)
        if isinstance(inner, list):
            for name, off, sz, kind in leaves(structs, ty, f"{prefix}{field}."):
                yield name, f"{offset} + {off}", sz, kind
            continue
        base = inner or ty
        yield prefix + field, offset, size, base if base in INTS else "bytes"


def rust_source(structs, requests):
    lines = [
        "use caliptra_api::mailbox::*;",
        "use std::mem::{offset_of, size_of};",
        "fn field_size<T, F>(_: fn(&T) -> &F) -> usize { size_of::<F>() }",
        "fn main() {",
    ]
    for cmd, struct in sorted(requests.items()):
        lines.append(f'println!("{cmd} {{}}", size_of::<{struct}>());')
        for name, offset, size, kind in leaves(structs, struct):
            lines.append(f'println!("{cmd} {name} {{}} {{}} {kind}", {offset}, {size});')
    lines.append("}")
    return "\n".join(lines) + "\n"


def run_layout_program(release_dir, source):
    """Build `source` against the release's caliptra-api and return its output."""
    with open(os.path.join(release_dir, "Cargo.toml")) as f:
        dep = re.search(r"^caliptra-api = .*$", f.read(), re.M)
    if not dep:
        raise SystemExit(f"error: no caliptra-api dependency in {release_dir}/Cargo.toml")
    # Under the release directory, so that its toolchain is used.
    crate = os.path.join(release_dir, "target", "mailbox-layouts")
    os.makedirs(os.path.join(crate, "src"), exist_ok=True)
    with open(os.path.join(crate, "Cargo.toml"), "w") as f:
        f.write(
            '[package]\nname = "mailbox-layouts"\nversion = "0.1.0"\nedition = "2021"\n\n'
            f"[workspace]\n\n[dependencies]\n{dep[0]}\n"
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
        if len(parts) == 2:
            out[parts[0]] = {"size": int(parts[1]), "fields": []}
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
    p.add_argument("-o", "--output", required=True, help="output JSON path")
    args = p.parse_args()

    mailbox_rs = os.path.join(args.caliptra_sw, "api", "src", "mailbox.rs")
    if not os.path.exists(mailbox_rs):
        print(f"error: {mailbox_rs} not found", file=sys.stderr)
        sys.exit(1)
    with open(mailbox_rs) as f:
        text = strip_comments(f.read())
    structs = parse_structs(text)
    requests = parse_requests(text)
    unknown = sorted(s for s in requests.values() if s not in structs)
    if unknown:
        raise SystemExit(f"error: no definition found for {', '.join(unknown)} in {mailbox_rs}")
    # A struct without fields (FIRMWARE_VERIFY's) stands for a bare image.
    requests = {c: s for c, s in requests.items() if structs[s]}
    result = layouts(run_layout_program(args.release_dir, rust_source(structs, requests)))
    with open(args.output, "w") as f:
        f.write("{\n")
        f.write(",\n".join(f" {json.dumps(c)}: {json.dumps(l)}" for c, l in sorted(result.items())))
        f.write("\n}\n")
    print(f"Wrote {args.output} ({len(result)} requests)")


if __name__ == "__main__":
    main()
