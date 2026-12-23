#!/usr/bin/env python3
# Copyright 2026 Daniel Morris
# SPDX-License-Identifier: Apache-2.0
"""AnTT theorem, verdict and refusal checks for the standalone TLS models."""

import argparse
import os
import re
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
            ("plaintext-before-finished", "can_exchange_app_data", "if state == C_CONNECTED { 1 } else { 0 }", "if state >= C_WAIT_FIN { 1 } else { 0 }"),
            ("nonce-reuse-wrap", "next_record_seq", "if seq == U64_MAX { SeqStep { next_seq: seq, ok: 0 } }", "if seq == U64_MAX { SeqStep { next_seq: 0, ok: 1 } }"),
            ("record-len-overflow", "validate_record_lengths", "if plain_len <= MAX_RECORD_PLAINTEXT && cipher_len <= MAX_RECORD_CIPHERTEXT { 1 } else { 0 }", "if plain_len <= MAX_RECORD_CIPHERTEXT && cipher_len <= MAX_RECORD_CIPHERTEXT { 1 } else { 0 }"),
            ("skip-server-finished", "client_fsm_step", "else if state == C_WAIT_CV && event == EV_RECV_CV { C_WAIT_FIN }", "else if state == C_WAIT_CV && event == EV_RECV_CV { C_CONNECTED }"),
            ("downgrade-tls12-accepted", "check_tls13_version", "if version == TLS_VERSION_1_3 { 1 } else { 0 }", "if version >= 0x0303 { 1 } else { 0 }"),
            ("alert-ignored", "client_fsm_step", "if state == C_CLOSED || event == EV_FATAL_ALERT { C_CLOSED }", "if state == C_CLOSED || event == EV_FATAL_ALERT { state }"),
            ("unexpected-client-event-kept-open", "client_fsm_step", "else { C_CLOSED }",
             "else if state == C_WAIT_CV && event == EV_SEND_CH { C_WAIT_SH } else { C_CLOSED }"),
            ("unoffered-cipher-selected", "select_cipher_suite", "if prefer_aes128 == 1 {\n        if offered_aes128 == 1", "if prefer_aes128 == 1 {\n        if offered_aes128 <= 1"),
            ("unoffered-alpn-selected", "select_alpn_protocol", "if client_mask >= 2 && server_mask >= 2 { ALPN_H2 }", "if server_mask >= 2 { ALPN_H2 }"),
        ],
    },
    "x509": {
        "source": ROOT / "crates/x509/tests/verify_x509.rt",
        "proof": ROOT / "crates/x509/tests/proofs.antt",
        "crate_name": "rattle_tls_verify_x509",
        "mutations": [
            ("x509-chain-depth-zero", "chain_depth_ok", "if depth >= 1 && depth <= max_depth { 1 } else { 0 }", "if depth <= max_depth { 1 } else { 0 }"),
            ("x509-expired-accepted", "validity_window_ok", "if not_before <= now_unix && now_unix <= not_after { 1 } else { 0 }", "if not_before <= now_unix { 1 } else { 0 }"),
            ("x509-non-ca-intermediate", "ca_constraint_ok", "else if is_ca == 1 && (has_pathlen == 0 || remaining_intermediates <= pathlen) {", "else if has_pathlen == 0 || remaining_intermediates <= pathlen {"),
            ("x509-tld-wildcard-allowed", "wildcard_pattern_ok", "else if star_count == 1 && star_is_whole_first_label == 1 && label_count >= 3 {", "else if star_count == 1 && star_is_whole_first_label == 1 && label_count >= 2 {"),
            ("tls-keyupdate-seq-not-reset", "key_update_step", "KeyUpdateStep { next_epoch: epoch + 1, next_seq: 0, ok: 1 }", "KeyUpdateStep { next_epoch: epoch + 1, next_seq: 1, ok: 1 }"),
        ],
    },
    "advanced": {
        "source": ROOT / "crates/core/tests/verify_tls_advanced.rt",
        "proof": ROOT / "crates/core/tests/proofs_adv.antt",
        "crate_name": "rattle_tls_verify_advanced",
        "mutations": [
            ("hrr-loop-allowed", "hrr_step", "HrrStep { next_seen: 1, ok: 0 }", "HrrStep { next_seen: 1, ok: 1 }"),
            ("cipher-sha384-wrong-hash", "cipher_hash_alg", "else if cipher == 0x1302 {\n        HASH_SHA384", "else if cipher == 0x1302 {\n        HASH_SHA256"),
            ("mtls-bypass-without-cv", "mtls_server_can_connect", "if client_cert_ok == 1 && client_cv_ok == 1 { 1 } else { 0 }", "if client_cert_ok == 1 { 1 } else { 0 }"),
            ("psk-expired-ticket-accepted", "psk_ticket_valid", "&& age_secs <= lifetime_secs", "&& age_secs <= PSK_MAX_LIFETIME_SECS"),
            ("x509-ca-missing-keycertsign", "x509_key_usage_ok", "if key_cert_sign == 1 { 1 } else { 0 }", "if key_cert_sign <= 1 { 1 } else { 0 }"),
            ("x509-wrong-eku-accepted", "x509_eku_ok", "else if has_client_auth == 1 {", "else if has_server_auth == 1 || has_client_auth == 1 {"),
        ],
    },
}


def check_inventory():
    """Don't let an empty or duplicated kernel suite count as refusal coverage."""
    required = {
        "core": {"plaintext-before-finished", "nonce-reuse-wrap", "record-len-overflow",
                 "skip-server-finished", "downgrade-tls12-accepted", "alert-ignored",
                 "unexpected-client-event-kept-open", "unoffered-cipher-selected", "unoffered-alpn-selected"},
        "x509": {"x509-chain-depth-zero", "x509-expired-accepted", "x509-non-ca-intermediate",
                 "x509-tld-wildcard-allowed", "tls-keyupdate-seq-not-reset"},
        "advanced": {"hrr-loop-allowed", "cipher-sha384-wrong-hash", "mtls-bypass-without-cv",
                     "psk-expired-ticket-accepted", "x509-ca-missing-keycertsign", "x509-wrong-eku-accepted"},
    }
    if SUITES.keys() != required.keys():
        raise SystemExit("Unexpected kernel suite inventory")
    for name, labels in required.items():
        controls = SUITES[name]["mutations"]
        if (len(controls) != len(labels) or {c[0] for c in controls} != labels
                or len({c[1:] for c in controls}) != len(labels) or any(c[2] == c[3] for c in controls)):
            raise SystemExit(f"Incomplete or repeated controls for {name}")


def mutations(cfg):
    """Bind each negative control to the function whose contract it must break."""
    text = cfg["source"].read_text()
    for label, function, old, new in cfg["mutations"]:
        body = re.search(rf"^pub fn {function}\(.*?^}}", text, re.MULTILINE | re.DOTALL)
        if not body or body[0].count(old) != 1:
            raise SystemExit(f"Missing or ambiguous mutation target: {label} in {function}")
        yield label, text[:body.start()] + body[0].replace(old, new) + text[body.end():], function


def rejected_goal(diagnostic: str, function: str) -> bool:
    errors = [line.strip() for line in diagnostic.splitlines() if line.lstrip().startswith("error:")]
    expected = {
        f"error: `{function}` has goals that proofs/ doesn't answer",
        f"error: `{function}` has goals that its tactic doesn't prove",
    }
    return bool(errors) and all(line in expected for line in errors)


def run_prove(source: Path, proof: Path, output: Path, crate_name: str, target: str, rattle_root: Path, threads: int, expected_goal: str = "") -> bool:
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
    res = subprocess.run(cmd, capture_output=bool(expected_goal), text=True)
    if expected_goal:
        combined = (res.stdout or "") + "\n" + (res.stderr or "")
        proof_rejected = (
            res.returncode == 1
            and not output.exists()
            and rejected_goal(combined, expected_goal)
        )
        if proof_rejected:
            print(f"[negative-proof] PASS: AnTT theorem rejected mutated `{crate_name}` (exit={res.returncode}, no binary emitted)")
            return True
        print(f"[negative-proof] FAIL: `{crate_name}` did NOT fail cleanly at AnTT theorem (rc={res.returncode}, bin={output.exists()})!", file=sys.stderr)
        print(combined, file=sys.stderr)
        return False
    if res.returncode != 0:
        raise SystemExit(res.returncode)
    if not output.is_file() or not output.stat().st_size:
        raise SystemExit(f"Missing or empty proof binary: {output}")
    return True


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--suite", default="all", choices=["core", "x509", "advanced", "all"])
    ap.add_argument("--target", default="arm64-macos", choices=["arm64-macos", "aarch64-linux", "x86_64-linux"])
    ap.add_argument("--negative", action="store_true")
    ap.add_argument("-j", "--threads", type=int, default=8)
    args = ap.parse_args()

    check_inventory()
    suites = list(SUITES) if args.suite == "all" else [args.suite]
    for s in suites:
        cfg = SUITES[s]
        src = cfg["source"]
        proof = cfg["proof"]
        cname = cfg["crate_name"]
        out = ROOT / "build" / f"{cname}-{args.target}"
        run_prove(src, proof, out, cname, args.target, DEFAULT_RATTLE, args.threads)

        if args.negative:
            muts = list(mutations(cfg))
            with tempfile.TemporaryDirectory(prefix=f"rattle-tls-neg-{s}-") as tmp:
                for label, mutated, function in muts:
                    mut = Path(tmp) / f"{label}.rt"
                    mut_out = Path(tmp) / f"{label}.bin"
                    mut.write_text(mutated, encoding="utf-8")
                    safe_crate = f"neg_{label.replace('-', '_')}"
                    print(f"[negative-proof] testing mutation `{label}` ...", flush=True)
                    if not run_prove(mut, proof, mut_out, safe_crate, args.target, DEFAULT_RATTLE, args.threads, function):
                        raise SystemExit(1)
            print(f"[negative-proof] ALL {len(muts)}/{len(muts)} NON-DEAD NEGATIVE MUTATIONS FOR `{s}` REJECTED ({args.target})!")


if __name__ == "__main__":
    main()
