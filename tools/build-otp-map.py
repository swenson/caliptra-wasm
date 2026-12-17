#!/usr/bin/env python3
# Licensed under the Apache-2.0 license
"""Generate otp-map.json: the partitions and fuses of a release's OTP memory.

Reads the OTP partitions and fuse entries from the register crate that
caliptra-mcu-sw generates, and the encoding of the life cycle state from its
otp-lifecycle crate. The emulator page shows OTP memory with it.

Output:

    {"partitions": [{"name": "svn_partition", "offset": 952, "size": 40,
                     "secret": false, "digest": null, "zeroizable": false,
                     "fuses": [["cptra_core_runtime_svn", 956, 16, "Single", 128, 1], ...]}, ...],
     "lifecycle": {"states": {"00..": "raw", ...}, "counts": {"00..": 0, ...}}}

Each fuse is [name, offset, size, layout, bits, duplication]. The fuses of a
partition are in order and do not overlap. The life cycle tables map the stored
bytes to the state and to the number of transitions.

Usage:
    ./tools/build-otp-map.py --mcu-sw PATH --hw-rev 2.1 -o OUTPUT
"""

import argparse
import json
import os
import re

# The contents of the partitions that the register crate gives no entries for.
EXTRA_FUSES = {
    "secret_manuf_partition": [("cptra_core_uds_seed", 64)],
    **{f"secret_prod_partition_{i}": [(f"cptra_core_field_entropy_{i}", 8)] for i in range(4)},
    "life_cycle": [("lc_transition_count", 48), ("lc_state", 40)],
}


def field(block, name):
    return re.search(rf"\b{name}: ([^\n]*),", block)[1]


def parse_partitions(text):
    partitions = []
    for block in re.findall(r"^    OtpPartitionInfo \{(.*?)^    \}", text, re.S | re.M):
        digest = re.search(r"0x\w+", field(block, "digest_offset"))
        partitions.append({
            "name": field(block, "name").strip('"'),
            "offset": int(field(block, "byte_offset"), 0),
            "size": int(field(block, "byte_size"), 0),
            "secret": field(block, "secret") == "true",
            "digest": int(digest[0], 0) if digest else None,
            "zeroizable": field(block, "zeroizable") == "true",
        })
    return partitions


def parse_fuses(text):
    """All fuse entries, a firmware fuse before the hardware item it is in."""
    fuses = []
    for const, block in re.findall(r"^pub const (\w+): &FuseEntryInfo = &FuseEntryInfo \{(.*?)^\};", text, re.S | re.M):
        hardware = const.startswith("OTP_")
        name = field(block, "name").strip('"').lower()
        # The FPGA tests keep their own values in the vendor's fuses.
        if name.startswith("fpga_test_"):
            if not hardware:
                continue
            name = const.removeprefix("OTP_").lower()
        layout, args = re.search(r"layout: FuseLayoutType::(\w+) \{(.*?)\}", block, re.S).groups()
        if layout.startswith("Word"):
            raise SystemExit(f"error: {name} has layout {layout}, which www/decode.js does not read")
        numbers = dict(re.findall(r"(\w+): (\d+)", args))
        bits, duplication = int(numbers["bits"]), int(numbers.get("duplication", 1))
        # A value can continue in the next hardware item.
        size = max(int(field(block, "byte_size"), 0), bits * duplication // 8)
        fuse = [name, int(field(block, "byte_offset"), 0), size, layout, bits, duplication]
        fuses.append((fuse[1], hardware, fuse))
    return [fuse for _, _, fuse in sorted(fuses)]


def place_fuses(partition, fuses):
    """The partition's fuses, without overlaps."""
    end = partition["offset"]
    limit = partition["digest"] or partition["offset"] + partition["size"]
    placed = []
    for name, size in EXTRA_FUSES.get(partition["name"], []):
        placed.append([name, end, size, "Single", size * 8, 1])
        end += size
    for name, offset, size, *layout in fuses:
        if not partition["offset"] <= offset < limit:
            continue
        stop = offset + size
        offset = max(offset, end)
        if offset < stop:
            placed.append([name, offset, stop - offset, *layout])
            end = stop
    if not placed or end > limit:
        raise SystemExit(f"error: {partition['name']} has no fuses, or too many")
    return placed


def parse_lifecycle(text):
    """The stored bytes of each life cycle state and transition count."""
    words = {name: int(bits, 2) for name, bits in re.findall(r"const _?([ABCD]\d+): u16 = 0b(\d+);", text)}
    words["ZRO"] = 0

    def table(name):
        body = re.search(rf"const {name}: .*?= \[(.*?)^\];", text, re.S | re.M)[1]
        rows = [re.findall(r"\w+", row) for row in re.findall(r"\[(.*?)\]", body, re.S)]
        # Stored in reverse byte order.
        return [b"".join(words[w].to_bytes(2, "big") for w in row)[::-1].hex() for row in rows]

    names = re.findall(r'Self::\w+ => write!\(f, "(\w+)"\)', text)
    counts = table("COUNTS")
    return {"states": dict(zip(table("STATES"), names)), "counts": dict(zip(counts, range(len(counts))))}


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--mcu-sw", required=True, help="caliptra-mcu-sw checkout (repository root)")
    p.add_argument("--hw-rev", required=True, help='hardware revision in that checkout, e.g. "2.1" or "latest"')
    p.add_argument("-o", "--output", required=True, help="output JSON path")
    args = p.parse_args()

    def read(*path):
        with open(os.path.join(args.mcu_sw, *path)) as f:
            return f.read()

    # 2.0's revision of caliptra-mcu-sw supports one hardware revision.
    src = "registers/generated-firmware/src"
    rev = "latest" if args.hw_rev == "latest" else "rev_" + args.hw_rev.replace(".", "_")
    if not os.path.isdir(os.path.join(args.mcu_sw, src, rev)):
        rev = ""
    text = read(src, rev, "fuses.rs")
    partitions, fuses = parse_partitions(text), parse_fuses(text)
    for partition in partitions:
        partition["fuses"] = place_fuses(partition, fuses)
    lifecycle = parse_lifecycle(read("common/otp-lifecycle/src/lib.rs"))

    with open(args.output, "w") as f:
        f.write('{"partitions": [\n')
        f.write(",\n".join(f" {json.dumps(partition)}" for partition in partitions))
        f.write(f'\n],\n"lifecycle": {json.dumps(lifecycle)}}}\n')
    print(f"Wrote {args.output} ({len(partitions)} partitions, {sum(len(p['fuses']) for p in partitions)} fuses)")


if __name__ == "__main__":
    main()
