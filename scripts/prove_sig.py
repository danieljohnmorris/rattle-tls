#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check the production signature library and its ECDSA refusal cases."""

import argparse
import os
from pathlib import Path
import re
import shutil
import signal
import tempfile
import time

import prove_crypto as crypto

ROOT = crypto.ROOT
TARGET = "//crates/sig:rattle_tls_sig"

# (label, file under crates/sig/src, old text, new text, obligation): each must make the proved
# build fail in the declaration named last.
MUTATIONS = [
    ("montgomery-carry", "bigint.rt", "(t[k1] as u64).wrapping_add(sk2 >> 32)", "(t[k] as u64).wrapping_add(sk2 >> 32)",
     "bigint-impl-MontCtx-mont_mul-loop-i-preserved"),
    ("montgomery-subtract", "bigint.rt", "sub_limbs_inplace(res.as_mut_slice(), self.m.as_slice())",
     "sub_limbs_inplace(res.as_mut_slice(), self.r_mod.as_slice())",
     "bigint-impl-MontCtx-mont_mul-returns"),
    ("add-carry", "bigint.rt", "(a[i] as u64).wrapping_add(b[i] as u64).wrapping_add(carry)",
     "(a[i] as u64).wrapping_add(b[i] as u64).wrapping_add(0)",
     "bigint-impl-MontCtx-mont_add-loop-i-preserved"),
    ("double-slope", "ecdsa.rt", "let m = mc.mont_add(d2.as_slice(), delta.as_slice());",
     "let m = mc.mont_add(d2.as_slice(), d2.as_slice());", "ecdsa-jac_double-returns"),
    ("double-at-zero", "ecdsa.rt", "if p.inf || mc.is_zero_mont(p.y.as_slice())", "if p.inf", "ecdsa-jac_double-returns"),
    ("add-opposite", "ecdsa.rt", "if mc.is_zero_mont(r.as_slice())", "if mc.is_zero_mont(h.as_slice())",
     "ecdsa-jac_add-returns-then-is_zero_mont"),
    ("add-x", "ecdsa.rt", "let two_v = mc.mont_add(v.as_slice(), v.as_slice());",
     "let two_v = mc.mont_add(v.as_slice(), u1.as_slice());", "ecdsa-jac_add-returns"),
    ("joint-both-bits", "ecdsa.rt", "{ acc = jac_add(mc, &acc, &gq); }", "{ acc = jac_add(mc, &acc, g); }",
     "ecdsa-shamir_mul-loop-i-preserved"),
    ("der-length", "ecdsa.rt", "let slen = der[off.saturating_add(1)]", "let slen = der[off.saturating_add(2)]",
     "ecdsa-decode_der_ecdsa_sig-returns"),
    ("der-negative", "ecdsa.rt", "send != end || (der[off] & 0x80) != 0", "send != end || (der[off] & 0x40) != 0",
     "ecdsa-decode_der_ecdsa_sig-returns"),
    ("zero-r", "ecdsa.rt", "if r.is_zero() ||", "if s.is_zero() ||", "ecdsa-ecdsa_verify_curve-returns"),
    ("s-range", "ecdsa.rt", "s.cmp_u(&n_big)", "s.cmp_u(&p_big)", "ecdsa-ecdsa_verify_curve-returns"),
    ("key-range", "ecdsa.rt", "|| qy_big.cmp_u", "|| qx_big.cmp_u", "ecdsa-ecdsa_verify_curve-returns"),
    ("off-curve", "ecdsa.rt", "if lhs != rhs", "if lhs != lhs", "ecdsa-ecdsa_verify_curve-returns"),
    ("infinity", "ecdsa.rt", "if res.inf ||", "if q_pt.inf ||", "ecdsa-ecdsa_verify_curve-returns"),
    ("curve-constant", "ecdsa.rt", "0x36,0x17,0xde,0x4a", "0x36,0x17,0xde,0x4b", "ecdsa-ecdsa_p384_verify_hash-returns"),
    ("curve-constant-p256", "ecdsa.rt", "0x4f,0xe3,0x42,0xe2", "0x4f,0xe3,0x42,0xe3", "ecdsa-ecdsa_p256_verify_hash-returns"),
    ("curve-order-p256", "ecdsa.rt", "&P256_P, &P256_N,", "&P256_P, &P256_P,", "ecdsa-ecdsa_p256_verify_hash-returns"),
    ("swapped-scalars", "ecdsa.rt", "&g_pt, &u1, &q_pt, &u2", "&g_pt, &u2, &q_pt, &u1", "ecdsa-ecdsa_verify_curve-returns"),
]


def declarations(crate: Path) -> dict[str, list[str]]:
    """For each proof file, the public declaration that each of its lines belongs to."""
    result = {}
    for path in (crate / "proofs").glob("*.antt"):
        current, lines = "", []
        for line in path.read_text().splitlines():
            if line.startswith("pub ") and not line.startswith(("pub mod", "pub from")):
                current = line.split()[1]
            lines.append(current)
        result[path.name] = lines
    return result


def _is_proof_failure(block: str) -> bool:
    """Return True only for known AnTT proof-failure diagnostics (not syntax/arg/scope errors)."""
    diagnostic, _, details = block.partition("\n")
    if diagnostic.startswith((
        "computed as far as they go, the two ",
        "as printed, the two ",
        "unfolded, the two types ",
        "`rw`: no occurrence",
        "`rw`: no part of the goal",
    )):
        return True
    if diagnostic.startswith("expected type `") and "but this has type `" in block:
        return True
    if "`grind` found no proof" in block or "`grind_qf` finds no proof" in block:
        return True
    if "`cc`: the equations do not join" in details:
        return True
    if "`omega`" in block and "found no proof" in block:
        return True
    return False


def rejected(status: int, output: str, obligation: str, owners: dict[str, list[str]]) -> bool:
    if status != 1:
        return False
    errors = [line.strip() for line in output.splitlines() if line.lstrip().startswith("ERROR:")]
    if (len(errors) < 2 or errors[-1] != "ERROR: Build did NOT complete successfully"
            or not all(re.search(rf"Checking the theorem of {TARGET}(\.tests)? failed: \(Exit 1\):", err) for err in errors[:-1])):
        return False
    blocks = re.split(r"^[ \t]*error: ", output, flags=re.M)[1:]
    counts = [int(m) for m in re.findall(r"^found (\d+) errors?$", output, re.M)]
    if not blocks or sum(counts) != len(blocks):
        return False
    hit = set()
    for block in blocks:
        # A renamed hypothesis or goal breaks a proof without showing that the property fails.
        if re.search(r"has no field|can be named from here|is not in scope", block):
            return False
        if "has goals that its tactic doesn't prove" in block or "`grind` stopped" in block or "its own limit" in block:
            continue
        if not _is_proof_failure(block):
            return False
        location = re.search(r"^\s*--> crates/sig/proofs/(\w+\.antt):(\d+):\d+$", block, re.M)
        if not location or not 1 <= int(location[2]) <= len(owners.get(location[1], [])):
            return False
        hit.add(owners[location[1]][int(location[2]) - 1])
    return obligation in hit


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rattle", type=Path, default=os.environ.get("RATTLE_DIR", ROOT / ".rattle/rattle"))
    parser.add_argument("--bazel", type=Path, default=os.environ.get("BAZEL", ROOT / "build/downloads/bazel"))
    args = parser.parse_args()
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, crypto.terminate)
    rattle, bazel = args.rattle.resolve(), args.bazel.resolve()
    crypto.check_pin(rattle, bazel)
    with tempfile.TemporaryDirectory(prefix="rattle-sig-") as tmp:
        work = Path(tmp) / "workspace"
        crypto.workspace(work, rattle, ["crypto", "sig"])
        package = work / "crates/sig"
        owners = declarations(package)

        def positive(label: str) -> None:
            status, output = crypto.build(work, bazel, 2100, TARGET)
            print(output, flush=True)
            if status:
                raise SystemExit(f"{label}: proof build failed ({status})")
            crypto.require_proof(work, "sig")

        positive("baseline")
        for name, rel, old, new, obligation in MUTATIONS:
            path = package / "src" / rel
            source = path.read_text()
            path.write_text(crypto.mutate(source, (name, rel, old, new)))
            start = time.monotonic()
            try:
                status, output = crypto.build(work, bazel, 300, TARGET)
            finally:
                path.write_text(source)
            if not rejected(status, output, obligation, owners):
                print(output, flush=True)
                raise SystemExit(f"{name}: expected a refusal in {obligation}, got exit {status}")
            print(f"{name}: refused in {obligation} ({time.monotonic() - start:.1f}s)", flush=True)
        positive("restored")
    print(f"Verified {len(MUTATIONS)} refusals and restored production proof")


if __name__ == "__main__":
    main()
