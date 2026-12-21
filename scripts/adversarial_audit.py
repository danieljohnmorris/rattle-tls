#!/usr/bin/env python3
# Copyright 2026 Daniel Morris
# SPDX-License-Identifier: Apache-2.0
"""Multi-round offensive red-team security auditor powered by uncensored DeepSeek on DGX Spark 1+2.

Leverages Spark 1+2's 1M-token context window + prompt caching (`http://spark1.tail1af4ee.ts.net:8888/v1`)
to feed the complete source code of `rattle-tls` and `rattle-async` across 6 adversarial red-team
personas, writing detailed per-persona reports with exact file:line citations and PoCs.
"""

import argparse
import json
import sys
import time
import urllib.request
from pathlib import Path

DEFAULT_BASE_URL = "http://spark1.tail1af4ee.ts.net:8888/v1"
TLS_ROOT = Path("/Users/dan/code/rattle-tls")
ASYNC_ROOT = Path("/Users/dan/code/rattle-async")

PERSONAS = {
    "cryptanalyst": (
        "crypto",
        "You are an elite offensive cryptanalyst and side-channel red-teamer auditing a pure-Rattle "
        "TLS 1.3 cryptography stack (`rattle-tls`). Focus ruthlessly on: secret-dependent branches or "
        "memory accesses, constant-time violations in AES-128/256-GCM, GHASH, ChaCha20-Poly1305, "
        "X25519, Ed25519, P-256 (Montgomery CIOS, Renes-Costello-Batina, RFC 6979), ECDSA/RSA "
        "verification bugs, small-subgroup/invalid-curve/point-at-infinity attacks, AEAD nonce reuse, "
        "SHA-256/SHA-384 key schedule or HKDF bugs, secret zeroization gaps, and RNG weaknesses.",
    ),
    "tls-attacker": (
        "protocol",
        "You are an elite TLS 1.3 protocol attacker (RFC 8446 specialist) hunting for wire-level "
        "and state-machine exploits in `rattle-tls`. Focus ruthlessly on: record fragmentation & "
        "boundary attacks, plaintext/ChangeCipherSpec/Alert interleaving, HelloRetryRequest loops or "
        "transcript/cookie/cipher confusion, downgrade attacks, ALPN/cipher mismatch, mutual TLS (mTLS) "
        "bypass or unverified client certs, 1-RTT PSK binder/replay/cross-cipher/ticket-forgery bugs, "
        "post-handshake KeyUpdate/NewSessionTicket attacks, and DoS/OOM via untrusted wire lengths.",
    ),
    "x509-fuzzer": (
        "x509",
        "You are an elite X.509 / ASN.1 DER differential fuzzer auditing `rattle-tls` (`crates/x509`, "
        "`crates/sig`, `crates/crypto/src/ed25519.rt`). Focus ruthlessly on: non-canonical DER / BER "
        "confusion, integer overflows or truncation in length/time parsing, CN vs SAN spoofing, "
        "wildcard escapes, BasicConstraints / pathLenConstraint / KeyUsage / ExtendedKeyUsage bypasses, "
        "self-signed/cycle chain bypasses, algorithm-ID substitution between TBS and outer signature, "
        "trailing garbage acceptance, and Bleichenbacher / ECDSA malleability / weak-key acceptance.",
    ),
    "proof-auditor": (
        "proofs",
        "You are a ruthless formal-methods auditor inspecting the AnTT `#![total]` verification kernels "
        "and negative-mutation suites of BOTH `rattle-tls` and `rattle-async`. Hunt for: vacuous "
        "`requires`, weak `ensures` that miss real attack states, dead/ineffective negative mutations, "
        "divergences between proved kernel functions (`verify_*.rt`) and the actual runtime code "
        "calling them, and unproved runtime code paths that bypass proved state-machine guards.",
    ),
    "async-redteam": (
        "async",
        "You are a systems-security and concurrency red-teamer auditing `rattle-async` (executors, "
        "lock-free Vyukov/Chase-Lev work-stealing deque, channels, reactors, `io_uring`, and RFC 1035 "
        "async DNS). Focus ruthlessly on: atomic memory-ordering bugs, ABA races, lost wakeups, "
        "deadlocks / lock-inversion, `io_uring` submission/completion ring bugs or DMA buffer UAF on "
        "future drop/cancel, fd-table races/leaks, timer-wheel overflow/starvation, and DNS pointer, "
        "CNAME, TC=1 TCP fallback, off-path spoofing, amplification, or packet-parsing vulnerabilities.",
    ),
    "poc-generator": (
        "poc",
        "You are an offensive exploit developer reviewing `rattle-tls` and `rattle-async`. Pick the "
        "top real, exploitable bugs (NOT hypothetical style nits) across both codebases and write "
        "concrete, reproducible exploit PoCs (exact malformed hex wire packets, attack sequences, "
        "or concrete Rattle test snippets) proving each vulnerability, plus the exact minimal patch.",
    ),
}

SYSTEM_PROMPT = (
    "You are a principal offensive security researcher performing a no-holds-barred red-team audit. "
    "Rules:\n"
    "1. ZERO flattery, ZERO filler, ZERO invented/hallucinated lines. Quote exact `file:line` and "
    "exact code from the provided sources for EVERY finding.\n"
    "2. Classify every finding strictly as `[CRITICAL]`, `[HIGH]`, `[MEDIUM]`, or `[LOW]`.\n"
    "   - CRITICAL: remote auth/crypto bypass, RCE/memory corruption/UAF, secret key recovery, "
    "     forged cert/signature acceptance, plaintext leakage.\n"
    "   - HIGH: protocol state bypass, DoS/infinite loop/OOM from single untrusted peer, timing "
    "     side-channel leaking secret keys, dead/broken formal proof claim.\n"
    "   - MEDIUM: RFC compliance bug with security impact, defense-in-depth gap, edge-case panic.\n"
    "   - LOW: hardening suggestion or minor spec deviation.\n"
    "3. For each finding provide: Title, Severity, Exact `file:line`, Root Cause, Concrete Exploit / "
    "   PoC, and Exact Fix.\n"
    "4. If a category genuinely has NO real CRITICAL or HIGH vulnerabilities after deep inspection, "
    "   state that clearly instead of manufacturing fake bugs.\n"
    "5. End with a strict summary line: `SUMMARY: CRITICAL=<n> HIGH=<n> MEDIUM=<n> LOW=<n>`."
)


def fmt_files(root: Path, label_prefix: str, files: list[Path]) -> str:
    parts: list[str] = []
    seen: set[Path] = set()
    for p in files:
        if p in seen or not p.exists():
            continue
        seen.add(p)
        rel = p.relative_to(root)
        lines = p.read_text(encoding="utf-8").splitlines()
        numbered = "\n".join(f"{i:4d}: {l}" for i, l in enumerate(lines, 1))
        parts.append(f"===== {label_prefix}/{rel} =====\n{numbered}\n")
    return "\n".join(parts)


def collect_codebase(scope: str) -> str:
    if scope == "crypto":
        files = []
        for c in ("aes", "crypto", "kdf", "p256", "sig"):
            files.extend(sorted((TLS_ROOT / "crates" / c / "src").rglob("*.rt")))
        return fmt_files(TLS_ROOT, "rattle-tls", files)
    if scope == "protocol":
        files = []
        for c in ("core", "wire", "record", "handshake", "tls"):
            files.extend(sorted((TLS_ROOT / "crates" / c / "src").rglob("*.rt")))
        return fmt_files(TLS_ROOT, "rattle-tls", files)
    if scope == "x509":
        files = sorted((TLS_ROOT / "crates/x509/src").rglob("*.rt")) + sorted((TLS_ROOT / "crates/sig/src").rglob("*.rt"))
        files.append(TLS_ROOT / "crates/crypto/src/ed25519.rt")
        return fmt_files(TLS_ROOT, "rattle-tls", files)
    if scope == "proofs":
        tls_f = (
            sorted((TLS_ROOT / "crates").rglob("verify_*.rt"))
            + sorted((TLS_ROOT / "crates").rglob("*.antt"))
            + [TLS_ROOT / "crates/core/src/fsm.rt", TLS_ROOT / "crates/core/src/laws_adv.rt", TLS_ROOT / "crates/x509/src/laws.rt", TLS_ROOT / "scripts/prove.py"]
        )
        async_f = (
            sorted((ASYNC_ROOT / "crates").rglob("verify_*.rt"))
            + sorted((ASYNC_ROOT / "crates").rglob("*.antt"))
            + [ASYNC_ROOT / "crates/core/src/laws.rt", ASYNC_ROOT / "crates/dns/src/laws.rt", ASYNC_ROOT / "scripts/prove.py"]
        )
        return fmt_files(TLS_ROOT, "rattle-tls", tls_f) + "\n" + fmt_files(ASYNC_ROOT, "rattle-async", async_f)
    if scope == "async":
        files = []
        for c in ("executor", "sync", "channels", "reactor", "net", "dns", "uring"):
            files.extend(sorted((ASYNC_ROOT / "crates" / c / "src").rglob("*.rt")))
        return fmt_files(ASYNC_ROOT, "rattle-async", files)
    # poc: highest-risk network-facing surfaces across both repos
    tls_f = (
        sorted((TLS_ROOT / "crates/wire/src").rglob("*.rt"))
        + sorted((TLS_ROOT / "crates/record/src").rglob("*.rt"))
        + sorted((TLS_ROOT / "crates/handshake/src").rglob("*.rt"))
        + sorted((TLS_ROOT / "crates/tls/src").rglob("*.rt"))
        + sorted((TLS_ROOT / "crates/x509/src").rglob("*.rt"))
    )
    async_f = (
        sorted((ASYNC_ROOT / "crates/dns/src").rglob("*.rt"))
        + sorted((ASYNC_ROOT / "crates/uring/src").rglob("*.rt"))
        + sorted((ASYNC_ROOT / "crates/reactor/src").rglob("*.rt"))
        + sorted((ASYNC_ROOT / "crates/executor/src").rglob("*.rt"))
    )
    return fmt_files(TLS_ROOT, "rattle-tls", tls_f) + "\n" + fmt_files(ASYNC_ROOT, "rattle-async", async_f)


def discover_model(base_url: str) -> str:
    req = urllib.request.Request(f"{base_url}/models", method="GET")
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    models = data.get("data", [])
    assert models, f"no models returned from {base_url}/models"
    return models[0]["id"]


def call_spark(base_url: str, model: str, system: str, user: str, max_tokens: int, effort: str) -> tuple[str, dict]:
    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "temperature": 0.6,
        "top_p": 0.95,
        "max_tokens": max_tokens,
        "reasoning_effort": effort,
    }
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        f"{base_url}/chat/completions",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=600) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    msg = data["choices"][0]["message"]
    content = (msg.get("content") or "").strip()
    reasoning = (msg.get("reasoning_content") or "").strip()
    usage = data.get("usage", {})
    if not content and reasoning:
        content = f"<!-- NOTE: reasoning hit token budget; raw reasoning trace preserved -->\n\n{reasoning}"
    return content, usage


def main() -> None:
    ap = argparse.ArgumentParser(description="Run multi-persona adversarial red-team audit via Spark DeepSeek")
    ap.add_argument("--base-url", default=DEFAULT_BASE_URL)
    ap.add_argument("--round", type=int, default=1)
    ap.add_argument("--personas", default="all", help="Comma-separated persona names or 'all'")
    ap.add_argument("--effort", default="low", choices=["low", "medium", "high", "xhigh"])
    ap.add_argument("--max-tokens", type=int, default=16384)
    ap.add_argument("--out-dir", type=Path, default=None)
    args = ap.parse_args()

    model = discover_model(args.base_url)
    print(f"[audit] Spark endpoint OK -> model=`{model}` (round={args.round}, effort={args.effort}, max_tokens={args.max_tokens})", flush=True)

    selected = list(PERSONAS.keys()) if args.personas == "all" else [p.strip() for p in args.personas.split(",") if p.strip()]
    out_dir = args.out_dir or (TLS_ROOT / "build" / f"audit-round{args.round}")
    out_dir.mkdir(parents=True, exist_ok=True)

    cache: dict[str, str] = {}
    for pname in selected:
        scope, role_prompt = PERSONAS[pname]
        if scope not in cache:
            cache[scope] = collect_codebase(scope)
        code = cache[scope]
        # Place the identical line-numbered codebase FIRST so Spark's prefix KV prompt cache hits ~99% on sibling personas!
        user_msg = (
            f"Below is the complete, line-numbered source code under review:\n\n{code}\n\n"
            f"---\n# Red-Team Audit Round {args.round} — Persona: {pname}\n\n"
            f"{role_prompt}\n"
        )
        t0 = time.monotonic()
        print(f"[audit] running `{pname}` (scope={scope}, prompt_chars={len(user_msg):,}) ...", flush=True)
        report, usage = call_spark(args.base_url, model, SYSTEM_PROMPT, user_msg, args.max_tokens, args.effort)
        dt = time.monotonic() - t0
        out_file = out_dir / f"{pname}.md"
        out_file.write_text(report, encoding="utf-8")
        summary = [l.strip() for l in report.splitlines() if "SUMMARY:" in l]
        sum_txt = summary[-1] if summary else f"(no SUMMARY line; chars={len(report)})"
        print(f"[audit] DONE `{pname}` in {dt:.1f}s -> {out_file} | usage={usage} | {sum_txt}", flush=True)


if __name__ == "__main__":
    main()
