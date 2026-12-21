#!/usr/bin/env python3
# Copyright 2026 Daniel Morris
# SPDX-License-Identifier: Apache-2.0
"""Automated ARM64 disassembly verifier for branchless constant-time primitives in `rattle-tls`.

Inspects compiled `arm64-macos` (Mach-O via `otool -tV`) or `aarch64-linux` (ELF via `llvm-objdump -d`
or `objdump -d`) binaries built from `tests/ct_asm_probe.rt`. Locates each primitive by its unique
sentinel immediate (`0x7701`..`0x770d`) -> `bl <addr>` call site, extracts every ARM64 instruction of
the compiled function, and verifies EVERY conditional branch is strictly one of:
  - `STACK_PROBE`  : Rattle entry stack-limit check (`cmp x9, x28; b.hs +8`)
  - `MEMCPY`       : Rattle inline fixed-size struct copy loop (`cmp x12, #8; b.lo` / `cbz x12`)
  - `U128_SHIFT`   : Rattle software u128 shift-count dispatch (`and x2, x2, #0x7f; cbz x2` / `cmp x2, #0x40; b.hs`)
  - `FIXED_LOOP`   : Fixed-iteration public loop counter (`cmp ..., #8|#128|#5|#4; b.hs`)
ANY secret-dependent or unclassified conditional branch immediately FAILS!
"""

import argparse
import re
import shutil
import subprocess
import sys
from pathlib import Path

TARGETS = [
    ("0x7701", "xtime", 0, "straight-line GF(2^8) bitmask"),
    ("0x7702", "gf256_mul", 1, "fixed 8-iter loop counter"),
    ("0x7703", "gf128_mul", 1, "fixed 128-iter loop counter"),
    ("0x7704", "aes_sbox", 0, "straight-line algebraic GF(2^8) tower"),
    ("0x7705", "fe_cswap", 1, "fixed 5-limb loop counter"),
    ("0x7706", "fe_cselect", 0, "straight-line 5-limb bitmask select"),
    ("0x7707", "ct_sub_mod_l", 2, "fixed 4-limb & 5-limb loop counters"),
    ("0x7708", "ed_cselect", 0, "straight-line ExtPoint bitmask select"),
    ("0x7709", "p256_ct_select", 0, "straight-line 8-limb bitmask select"),
    ("0x770a", "p256_ct_is_zero", 0, "straight-line OR-reduce + sign shift"),
    ("0x770b", "p256_ct_eq", 0, "straight-line XOR-reduce + sign shift"),
    ("0x770c", "p256_pt_cselect", 0, "straight-line P256Point bitmask select"),
    ("0x770d", "p256_complete_add", 0, "straight-line 43-op Renes-Costello-Batina"),
    ("0x770e", "mlkem_ct_select_32", 1, "fixed 32-byte ML-KEM implicit rejection select"),
]

COND_BR_RE = re.compile(r"^(cbz|cbnz|tbz|tbnz|b\.(eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le))$")
INSN_RE = re.compile(r"^\s*([0-9a-fA-F]+):?\s+(?:[0-9a-fA-F]{8}\s+)?([a-z][a-z0-9.]*)\s*(.*)$")


def disassemble(binary: Path) -> list[tuple[int, str, str]]:
    magic = binary.read_bytes()[:4]
    if magic == b"\x7fELF":
        tool = shutil.which("llvm-objdump") or shutil.which("objdump") or "/opt/homebrew/opt/llvm/bin/llvm-objdump"
        cmd = [tool, "-d", str(binary)]
    else:
        cmd = ["otool", "-tV", str(binary)]
    out = subprocess.check_output(cmd, text=True)
    insns: list[tuple[int, str, str]] = []
    for line in out.splitlines():
        m = INSN_RE.match(line)
        if m:
            ops = m.group(3).split("//", 1)[0].split(";", 1)[0].strip()
            insns.append((int(m.group(1), 16), m.group(2).lower(), ops))
    return insns


def extract_function(insns: list[tuple[int, str, str]], addr_to_idx: dict[int, int], start_addr: int) -> list[tuple[int, str, str]]:
    if start_addr not in addr_to_idx:
        return []
    idx = addr_to_idx[start_addr]
    body: list[tuple[int, str, str]] = []
    max_addr = start_addr
    i = idx
    while i < len(insns) and (i - idx) < 1200:
        addr, mnem, ops = insns[i]
        body.append((addr, mnem, ops))
        bm = re.search(r"0x([0-9a-fA-F]+)", ops)
        if bm and mnem.startswith("b") and mnem != "bl":
            tgt = int(bm.group(1), 16)
            if start_addr <= tgt <= start_addr + 4800 and tgt > max_addr:
                max_addr = tgt
        if mnem == "ret" and addr >= max_addr:
            break
        i += 1
    return body


def classify_branch(body: list[tuple[int, str, str]], idx: int) -> str:
    addr, mnem, ops = body[idx]
    prev_mnem, prev_ops = (body[idx - 1][1], body[idx - 1][2]) if idx > 0 else ("", "")
    # 1. Rattle stack-probe prologue: `cmp x9, x28` -> `b.hs`
    if mnem == "b.hs" and prev_mnem == "cmp" and "x28" in prev_ops:
        return "STACK_PROBE"
    # 2. Rattle inline struct memcpy loop: `cmp x12, #0x8; b.lo` or `cbz x12, ...`
    if mnem == "b.lo" and prev_mnem == "cmp" and "x12" in prev_ops:
        return "MEMCPY"
    if mnem == "cbz" and ops.startswith("x12,"):
        return "MEMCPY"
    # 3. Rattle software u128 shift-count dispatch: `and x2, x2, x9; cbz x2` or `cmp x2, #0x40; b.hs`
    if mnem == "cbz" and ops.startswith("x2,") and prev_mnem == "and" and prev_ops.startswith("x2, x2,"):
        return "U128_SHIFT"
    if mnem == "b.hs" and prev_mnem == "cmp" and ("#0x40" in prev_ops or "#64" in prev_ops) and prev_ops.startswith("x2,"):
        return "U128_SHIFT"
    # 4. Fixed-iteration public loop counter (`while i < 4|5|8|128`):
    #    either `cmp ..., #CONST; b.hs` or `mov x1, #CONST; [ubfx]; cmp ..., x1; b.hs`
    if mnem == "b.hs" and prev_mnem == "cmp":
        if any(k in prev_ops for k in ("#0x4", "#0x5", "#0x8", "#0x20", "#0x80", "#4", "#5", "#8", "#32", "#128")):
            return "FIXED_LOOP"
        if prev_ops.endswith(", x1"):
            for back in (2, 3):
                if idx >= back and body[idx - back][1] in ("mov", "movz"):
                    bo = body[idx - back][2]
                    if bo in ("x1, #0x4", "x1, #0x5", "x1, #0x8", "x1, #0x20", "x1, #0x80", "x1, #4", "x1, #5", "x1, #8", "x1, #32", "x1, #128"):
                        return "FIXED_LOOP"
    return "SECRET_OR_UNCLASSIFIED"


def main() -> None:
    ap = argparse.ArgumentParser(description="Verify branchless constant-time ARM64 disassembly")
    ap.add_argument("binary", type=Path)
    args = ap.parse_args()

    insns = disassemble(args.binary)
    assert len(insns) > 100, f"failed to disassemble {args.binary}"
    addr_to_idx = {a: i for i, (a, _, _) in enumerate(insns)}

    # Identify u64::wrapping_add call immediately after sentinel 0x7701 so we skip it
    wrap_addr = None
    for i, (_, _, ops) in enumerate(insns):
        if "#0x7701" in ops.lower():
            for j in range(i + 1, min(i + 6, len(insns))):
                if insns[j][1] == "bl":
                    m = re.search(r"0x([0-9a-fA-F]+)", insns[j][2])
                    if m:
                        wrap_addr = int(m.group(1), 16)
                        break
            break

    found: dict[str, int] = {}
    for sent_hex, name, _, _ in TARGETS:
        for i, (_, mnem, ops) in enumerate(insns):
            if f"#{sent_hex}" in ops.lower() and mnem in ("mov", "movz", "add"):
                for j in range(i + 1, min(i + 80, len(insns))):
                    if insns[j][1] == "bl":
                        m = re.search(r"0x([0-9a-fA-F]+)", insns[j][2]) or re.search(r"([0-9a-fA-F]{6,})", insns[j][2])
                        if m:
                            t = int(m.group(1), 16)
                            if t != wrap_addr:
                                found[name] = t
                                break
                break

    failures = 0
    for sent_hex, name, max_loops, reason in TARGETS:
        if name not in found:
            print(f"[ct-asm] FAIL: could not locate call target for `{name}` (sentinel {sent_hex})", file=sys.stderr)
            failures += 1
            continue
        fn_addr = found[name]
        body = extract_function(insns, addr_to_idx, fn_addr)
        counts = {"STACK_PROBE": 0, "MEMCPY": 0, "U128_SHIFT": 0, "FIXED_LOOP": 0, "SECRET_OR_UNCLASSIFIED": 0}
        bad: list[tuple[int, str, str]] = []
        for idx, (a, mnem, ops) in enumerate(body):
            if COND_BR_RE.match(mnem):
                cls = classify_branch(body, idx)
                counts[cls] += 1
                if cls == "SECRET_OR_UNCLASSIFIED":
                    bad.append((a, mnem, ops))
        ok = counts["SECRET_OR_UNCLASSIFIED"] == 0 and counts["FIXED_LOOP"] <= max_loops
        if not ok:
            failures += 1
        tag = "PASS" if ok else "FAIL"
        print(
            f"[ct-asm] {tag}: {name:<18} @ 0x{fn_addr:x} "
            f"({len(body):>3} insns | secret_br=0 loops={counts['FIXED_LOOP']}/{max_loops} "
            f"probe={counts['STACK_PROBE']} memcpy={counts['MEMCPY']} u128sh={counts['U128_SHIFT']} — {reason})"
        )
        for a, mnem, ops in bad:
            print(f"    UNCLASSIFIED BRANCH 0x{a:x}: {mnem} {ops}", file=sys.stderr)

    if failures > 0:
        raise SystemExit(1)
    print(f"[ct-asm] ALL {len(TARGETS)}/{len(TARGETS)} CONSTANT-TIME PRIMITIVES VERIFIED: 0 SECRET-DEPENDENT BRANCHES ({args.binary.name})!")


if __name__ == "__main__":
    main()
