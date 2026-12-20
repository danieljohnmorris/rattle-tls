#!/usr/bin/env python3
# Copyright 2026 Daniel Morris
# SPDX-License-Identifier: Apache-2.0
"""AnTT theorem + verdict driver and automated 13-mutation negative proof suite for `rattle-tls`."""

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RATTLE = Path(os.environ.get("RATTLE_ROOT", "/Users/dan/code/rattle"))

SUITES = {
    "core": {
        "source": ROOT / "crates/core/tests/verify_tls_core.rt",
        "proof": ROOT / "crates/core/tests/proofs.antt",
        "crate_name": "rattle_tls_verify_core",
        "mutations": [
            ("plaintext-before-finished", "if state == C_CONNECTED { 1 } else { 0 }", "if state >= C_WAIT_FIN { 1 } else { 0 }"),
            ("nonce-reuse-wrap", "if seq == U64_MAX { SeqStep { next_seq: seq, ok: 0 } }", "if seq == U64_MAX { SeqStep { next_seq: 0, ok: 1 } }"),
            ("record-len-overflow", "if plain_len <= MAX_RECORD_PLAINTEXT && cipher_len <= MAX_RECORD_CIPHERTEXT { 1 } else { 0 }", "if plain_len <= MAX_RECORD_CIPHERTEXT && cipher_len <= MAX_RECORD_CIPHERTEXT { 1 } else { 0 }"),
            ("skip-server-finished", "else if state == C_WAIT_CV && event == EV_RECV_CV { C_WAIT_FIN }", "else if state == C_WAIT_CV && event == EV_RECV_CV { C_CONNECTED }"),
            ("downgrade-tls12-accepted", "if version == TLS_VERSION_1_3 { 1 } else { 0 }", "if version >= 0x0303 { 1 } else { 0 }"),
            ("alert-ignored", "if state == C_CLOSED || event == EV_FATAL_ALERT { C_CLOSED }", "if state == C_CLOSED { C_CLOSED }"),
            ("unoffered-cipher-selected", "if offered_aes128 == 1 { CIPHER_AES_128_GCM_SHA256 }", "if offered_aes128 <= 1 { CIPHER_AES_128_GCM_SHA256 }"),
            ("unoffered-alpn-selected", "if client_mask >= 2 && server_mask >= 2 { ALPN_H2 }", "if server_mask >= 2 { ALPN_H2 }"),
        ],
    },
    "x509": {
        "source": ROOT / "crates/x509/tests/verify_x509.rt",
        "proof": ROOT / "crates/x509/tests/proofs.antt",
        "crate_name": "rattle_tls_verify_x509",
        "mutations": [
            ("x509-chain-depth-zero", "if depth >= 1 && depth <= max_depth { 1 } else { 0 }", "if depth <= max_depth { 1 } else { 0 }"),
            ("x509-expired-accepted", "if not_before <= now_unix && now_unix <= not_after { 1 } else { 0 }", "if not_before <= now_unix { 1 } else { 0 }"),
            ("x509-non-ca-intermediate", "else if is_ca == 1 && (has_pathlen == 0 || remaining_intermediates <= pathlen) {", "else if has_pathlen == 0 || remaining_intermediates <= pathlen {"),
            ("x509-tld-wildcard-allowed", "else if star_count == 1 && star_is_whole_first_label == 1 && label_count >= 3 {", "else if star_count == 1 && star_is_whole_first_label == 1 && label_count >= 2 {"),
            ("tls-keyupdate-seq-not-reset", "KeyUpdateStep { next_epoch: epoch + 1, next_seq: 0, ok: 1 }", "KeyUpdateStep { next_epoch: epoch + 1, next_seq: 1, ok: 1 }"),
        ],
    },
}


def run_prove(source: Path, proof: Path, output: Path, crate_name: str, target: str, rattle_root: Path, threads: int, expect_fail: bool = False) -> bool:
    prove_script = rattle_root / "rattle" / "bootstrap" / "macos" / "prove_macos.py"
    rattle_bin = rattle_root / "build" / "rattle"
    logic_cache = rattle_root / "build" / "logic-cache"
    work_dir = ROOT / "build" / "verify" / f"{crate_name}-{target}"
    work_dir.mkdir(parents=True, exist_ok=True)
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists():
        output.unlink()
    cmd = [
        sys.executable, str(prove_script),
        "--rattle", str(rattle_bin), "--logic-cache", str(logic_cache),
        "--work", str(work_dir), "--crate-name", crate_name, "--target", target,
        "-j", str(threads), "--proof", f"Lib.antt={proof.resolve()}",
        str(source.resolve()), str(output.resolve()),
    ]
    res = subprocess.run(cmd, capture_output=expect_fail, text=True)
    if expect_fail:
        rejected = res.returncode != 0 and not output.exists()
        if rejected:
            print(f"[negative-proof] PASS: AnTT rejected mutated `{crate_name}` (exit={res.returncode}, no binary emitted)")
            return True
        print(f"[negative-proof] FAIL: AnTT unexpectedly accepted `{crate_name}`!", file=sys.stderr)
        print(res.stdout + res.stderr, file=sys.stderr)
        return False
    if res.returncode != 0:
        raise SystemExit(res.returncode)
    return True


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--suite", default="all", choices=["core", "x509", "all"])
    ap.add_argument("--target", default="arm64-macos", choices=["arm64-macos", "aarch64-linux", "x86_64-linux"])
    ap.add_argument("--negative", action="store_true")
    ap.add_argument("-j", "--threads", type=int, default=8)
    args = ap.parse_args()

    suites = ["core", "x509"] if args.suite == "all" else [args.suite]
    for s in suites:
        cfg = SUITES[s]
        src = cfg["source"]
        proof = cfg["proof"]
        cname = cfg["crate_name"]
        out = ROOT / "build" / f"{cname}-{args.target}"
        run_prove(src, proof, out, cname, args.target, DEFAULT_RATTLE, args.threads, expect_fail=False)

        if args.negative:
            text = src.read_text(encoding="utf-8")
            muts = cfg["mutations"]
            with tempfile.TemporaryDirectory(prefix=f"rattle-tls-neg-{s}-") as tmp:
                for label, old, new in muts:
                    assert old in text, f"mutation target missing: {label}"
                    mut = Path(tmp) / f"{label}.rt"
                    mut_out = Path(tmp) / f"{label}.bin"
                    mut.write_text(text.replace(old, new, 1), encoding="utf-8")
                    print(f"[negative-proof] testing mutation `{label}` ...", flush=True)
                    if not run_prove(mut, proof, mut_out, f"neg_{label}", args.target, DEFAULT_RATTLE, args.threads, expect_fail=True):
                        raise SystemExit(1)
            print(f"[negative-proof] ALL {len(muts)}/{len(muts)} NEGATIVE MUTATIONS FOR `{s}` REJECTED ({args.target})!")


if __name__ == "__main__":
    main()
