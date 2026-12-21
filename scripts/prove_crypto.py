#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Proved build of `crates/crypto` with the pinned anthropics/rattle toolchain, and its negative controls.

The crate's contracts (`src/sha256.rt`), spec (`specs/`) and proofs (`proofs/`) are checked by a proved
`bazel build` of the crate inside a checkout of anthropics/rattle at `RATTLE_REV` (toolchain/pin.env).

    python3 scripts/prove_crypto.py --rattle PATH/TO/anthropics-rattle/rattle [--negative]

With `--negative`, each mutation below is applied to a copy of the crate, and the proved build must refuse
it at the crate's proof check (its theorem, or a goal that its proofs leave open). No mutation touches the
checkout.
"""

import argparse
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CRATE = ROOT / "crates" / "crypto"
PACKAGE = "rattle_tls_crypto_check"
TARGET = f"//{PACKAGE}:rattle_tls_crypto"

# (label, file under crates/crypto, old text, new text): each must make the proved build fail.
MUTATIONS = [
    ("sha256-round-constant", "src/sha256.rt", "0x428a2f98", "0x428a2f99"),
    ("sha256-initial-hash", "src/sha256.rt", "0x6a09e667, 0xbb67ae85", "0x6a09e666, 0xbb67ae85"),
    ("sha256-bsig0-rotation", "src/sha256.rt", "rotr32(a, 2) ^ rotr32(a, 13)", "rotr32(a, 2) ^ rotr32(a, 12)"),
    ("sha256-ssig0-shift", "src/sha256.rt", "(w15 >> 3)", "(w15 >> 4)"),
    ("sha256-ch-not", "src/sha256.rt", "((!e) & g)", "(e & g)"),
    ("sha256-schedule-tap", "src/sha256.rt", "w[wi.saturating_sub(7)]", "w[wi.saturating_sub(6)]"),
    ("sha256-length-field-offset", "src/sha256.rt", "total_blk.saturating_sub(8)", "total_blk.saturating_sub(7)"),
    ("sha256-padding-marker", "src/sha256.rt", "pad[rem] = 0x80;", "pad[rem] = 0x01;"),
    ("sha256-length-bits", "src/sha256.rt", "(data.len() as u64).wrapping_mul(8)", "(data.len() as u64).wrapping_mul(7)"),
    ("sha256-final-add", "src/sha256.rt", "st[7] = st[7].wrapping_add(h);", "st[7] = st[7].wrapping_add(g);"),
    ("sha256-digest-byte-order", "src/sha256.rt", "out[o] = b[0]; out[o + 1] = b[1];", "out[o] = b[1]; out[o + 1] = b[0];"),
]


def pinned_rev() -> str:
    for line in (ROOT / "toolchain" / "pin.env").read_text(encoding="utf-8").splitlines():
        if line.startswith("RATTLE_REV="):
            return line.split("=", 1)[1].strip()
    raise SystemExit("error: RATTLE_REV missing from toolchain/pin.env")


def check_pin(rattle: Path) -> None:
    rev = subprocess.run(["git", "-C", str(rattle), "rev-parse", "HEAD"], capture_output=True, text=True)
    want = pinned_rev()
    if rev.returncode != 0:
        print(f"[prove-crypto] note: {rattle} is not a git checkout; cannot confirm it is {want}", flush=True)
    elif rev.stdout.strip() != want:
        raise SystemExit(f"error: {rattle} is at {rev.stdout.strip()}, toolchain/pin.env pins {want}")


def stage(rattle: Path, mutation=None) -> None:
    dest = rattle / PACKAGE
    if dest.exists():
        shutil.rmtree(dest)
    for part in ("src", "specs", "proofs"):
        shutil.copytree(CRATE / part, dest / part)
    # Inside the rattle module itself, `@rattle//` is spelled `//`.
    build_file = (CRATE / "BUILD.bazel").read_text(encoding="utf-8").replace("@rattle//", "//")
    (dest / "BUILD.bazel").write_text(build_file, encoding="utf-8")
    if mutation:
        _, rel, old, new = mutation
        path = dest / rel
        text = path.read_text(encoding="utf-8")
        assert text.count(old) == 1, f"mutation target must occur once: {mutation[0]}"
        path.write_text(text.replace(old, new, 1), encoding="utf-8")


def build(rattle: Path, bazel: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run([*bazel, "build", TARGET], cwd=rattle, capture_output=True, text=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rattle", type=Path, default=Path(os.environ.get("RATTLE_DIR", ROOT / ".rattle" / "rattle")),
                    help="the rattle/ folder of an anthropics/rattle checkout at RATTLE_REV")
    ap.add_argument("--bazel", default=os.environ.get("BAZEL", "bazel"), help="bazel command, with startup options")
    ap.add_argument("--negative", action="store_true")
    args = ap.parse_args()
    rattle = args.rattle.resolve()
    bazel = shlex.split(args.bazel)
    check_pin(rattle)
    try:
        stage(rattle)
        res = build(rattle, bazel)
        if res.returncode != 0:
            print(res.stdout + res.stderr, file=sys.stderr)
            print("[prove-crypto] FAIL: proved build of rattle_tls_crypto failed", file=sys.stderr)
            return 1
        print("[prove-crypto] PASS: proved build of rattle_tls_crypto", flush=True)
        if args.negative:
            failed = 0
            for mutation in MUTATIONS:
                stage(rattle, mutation)
                res = build(rattle, bazel)
                out = res.stdout + res.stderr
                if res.returncode != 0 and (f"Checking the theorem of {TARGET}" in out or "goals that" in out):
                    print(f"[prove-crypto] PASS: mutation `{mutation[0]}` refused by the proof check", flush=True)
                elif res.returncode != 0:
                    print(f"[prove-crypto] FAIL: mutation `{mutation[0]}` failed outside the proof check", file=sys.stderr)
                    print(out, file=sys.stderr)
                    failed += 1
                else:
                    print(f"[prove-crypto] FAIL: mutation `{mutation[0]}` was accepted", file=sys.stderr)
                    failed += 1
            if failed:
                return 1
            print(f"[prove-crypto] PASS: all {len(MUTATIONS)}/{len(MUTATIONS)} negative mutations refused")
        return 0
    finally:
        shutil.rmtree(rattle / PACKAGE, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
