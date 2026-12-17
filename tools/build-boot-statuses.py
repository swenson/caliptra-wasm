#!/usr/bin/env python3
# Licensed under the Apache-2.0 license
"""Generate boot-statuses.json: the statuses a release's firmware reports.

Reads the boot statuses of the Caliptra ROM, FMC and runtime from caliptra-sw,
and those of the MCU ROM and the MCU boot milestones from caliptra-mcu-sw. The
emulator page offers them as places to pause. Statuses that the firmware
defines but never reports are left out.

Output:

    [{"group": "Caliptra ROM", "register": "caliptra",
      "statuses": [["IDevIdDecryptUdsComplete", 1], ...]}, ...]

"register" is where the status appears: "caliptra" (CPTRA_BOOT_STATUS),
"checkpoint" or "milestone" (the low and high halves of the MCI's
FW_FLOW_STATUS; a milestone is a bit).

Usage:
    ./tools/build-boot-statuses.py --caliptra-sw PATH [--mcu-sw PATH] -o OUTPUT
"""

import argparse
import json
import os
import re

# The ROM reports its statuses in the order of their values, except that it
# starts with these,
FIRST = ["CfiInitialized", "KatStarted", "KatComplete", "ColdResetStarted"]
# and reports the first of these right after the second.
PCR_KEY, FMC_ALIAS_KEY = "PcrSigningKeyPairDerivationComplete", "FmcAliasKeyPairDerivationComplete"


def read(*path):
    with open(os.path.join(*path)) as f:
        return f.read()


def sources(root, dirs):
    """The text of all Rust sources in `dirs`."""
    return "\n".join(
        read(directory, name)
        for top in dirs
        for directory, _, names in os.walk(os.path.join(root, top))
        for name in names if name.endswith(".rs"))


def enum_statuses(text, enum):
    """The variants of `enum`, whose values are a constant plus or minus a number."""
    consts = {name: int(value, 0) for name, value in re.findall(r"^const (\w+_BASE): u\d+ = (\w+);", text, re.M)}
    body = re.search(rf"^pub enum {enum} \{{(.*?)^\}}", text, re.S | re.M)[1]
    return [[name, consts[base] + int((sign + number) or 0)]
            for name, base, sign, number in re.findall(r"^    (\w+) = (\w+)(?: ([+-]) (\d+))?,", body, re.M)]


def in_boot_order(rom):
    values = dict(rom)
    values |= {name: i - len(FIRST) for i, name in enumerate(FIRST)}
    if PCR_KEY in values:
        values[PCR_KEY] = values[FMC_ALIAS_KEY] + 0.5
    return sorted(rom, key=lambda status: values[status[0]])


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--caliptra-sw", required=True)
    parser.add_argument("--mcu-sw")
    parser.add_argument("-o", "--output", required=True)
    args = parser.parse_args()

    core, mcu = args.caliptra_sw, args.mcu_sw
    rom = enum_statuses(read(core, "common/src/boot_status.rs"), "RomBootStatus")
    core_sources = sources(core, ["rom/dev/src", "fmc/src", "runtime/src"])
    groups = [
        ("Caliptra ROM", "caliptra", in_boot_order(rom), core_sources),
        ("Caliptra FMC", "caliptra", enum_statuses(read(core, "fmc/src/boot_status.rs"), "FmcBootStatus"), core_sources),
        ("Caliptra runtime", "caliptra", enum_statuses(read(core, "runtime/src/lib.rs"), "RtBootStatus"), core_sources),
    ]
    if mcu:
        text = read(mcu, "romtime/src/boot_status.rs")
        milestones = [[name, 1 << int(bit)] for name, bit in re.findall(r"const (\w+)\s*= 0b1 << (\d+);", text)]
        mcu_sources = sources(mcu, ["rom/src", "runtime/kernel/capsules/src", "platforms/emulator"])
        groups += [
            ("MCU ROM", "checkpoint", enum_statuses(text, "McuRomBootStatus"), mcu_sources),
            ("MCU milestones", "milestone", milestones, mcu_sources),
        ]

    out = []
    for group, register, statuses, text in groups:
        # A use of the status, as opposed to its definition.
        reported = [s for s in statuses if re.search(rf"\b{s[0]}\b(?! =)", text)]
        if not reported:
            raise SystemExit(f"no statuses found for {group}")
        out.append({"group": group, "register": register, "statuses": reported})
    with open(args.output, "w") as f:
        json.dump(out, f, separators=(",", ":"))
        f.write("\n")
    print(f"Wrote {args.output}: " + ", ".join(f"{len(g['statuses'])} {g['group']}" for g in out))


if __name__ == "__main__":
    main()
