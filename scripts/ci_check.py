#!/usr/bin/env python3
# Copyright 2026 Daniel Morris
# SPDX-License-Identifier: Apache-2.0
"""CI & guardrail verification script for `rattle-tls`."""

import json
import tomllib
from pathlib import Path

from build import TLS_CRATES

ROOT = Path(__file__).resolve().parent.parent
CRATES = ["core", "wire", "aes", "crypto", "kdf", "mlkem", "p256", "sig", "x509", "record", "handshake", "tls"]
MAX_LOC = 1000
CRATE_MAX_LOC = {"sig": 1500}
BANNED_RT = ["Pin::new_unchecked", "get_unchecked_mut", "Waker::from_raw", "RawWaker", "static AtomicU64"]
BANNED_HYPE = ["tokio-surpassing", "world-class", "flagship", "production-grade", "cutting-edge", "next-gen", "battle-tested"]
BANNED_ANTT = ["sorry", "admit", "postulate", "axiom"]


def check_inputs() -> None:
    """The native build and registry must see the same direct dependency edges."""
    crates = ROOT / "crates"
    expected = set(CRATES)
    names = [path.split("/")[0] for _, path, _ in TLS_CRATES]
    if set(names) != expected or len(names) != len(expected):
        raise SystemExit("unexpected native crate inventory")
    if {p.parent.name for p in crates.glob("*/Seed.toml")} != expected:
        raise SystemExit("unexpected seed inventory")
    for name, source, deps in TLS_CRATES:
        crate = crates / source.split("/")[0]
        seed = tomllib.loads((crate / "Seed.toml").read_text(encoding="utf-8"))
        if seed["seed"]["name"] != name or seed["seed"]["kind"] != "lib":
            raise SystemExit(f"wrong seed identity for {crate.name}")
        # Independent of the checkout version: never require an unpublished patch.
        required = {
            dep: "^0.8.0" if dep == "rattle_async_core" else "^0.5.0"
            for dep in deps if dep not in {"core", "os", "std"}
        }
        if seed["dependencies"] != required:
            raise SystemExit(f"unexpected dependencies for {name}: expected {required}")
        if name == "rattle_tls":
            root = tomllib.loads((ROOT / "Seed.toml").read_text(encoding="utf-8"))
            if root["seed"]["name"] != name or root["seed"]["kind"] != "lib" or root["dependencies"] != required:
                raise SystemExit("root seed disagrees with TLS crate")
        for path in (crates / source, crate / "proofs/Lib.antt", crate / "BUILD.bazel"):
            if not path.is_file() or not path.read_bytes().strip():
                raise SystemExit(f"missing or empty input: {path}")


def main() -> None:
    seed = tomllib.loads((ROOT / "Seed.toml").read_text(encoding="utf-8"))
    ver = seed["seed"]["version"]
    if not __debug__:
        raise SystemExit("manifest guard requires Python assertions")
    check_inputs()
    manifests = ["Seed.toml", "Shed.toml", "Rattle.toml", "maraca.toml", "snekpm.toml"] + [f"crates/{c}/Seed.toml" for c in CRATES]
    for rel in manifests:
        p = ROOT / rel
        assert p.exists(), f"missing {rel}"
        raw = p.read_text(encoding="utf-8")
        for hw in BANNED_HYPE:
            assert hw not in raw.lower(), f"banned hype {hw!r} in {rel}"
        d = tomllib.loads(raw)
        v = d.get("seed", d.get("package", {})).get("version")
        assert v == ver, f"{rel} version {v} != {ver}"
    rb_raw = (ROOT / "rattlebell.json").read_text(encoding="utf-8")
    rb = json.loads(rb_raw)
    assert rb["version"] == ver, f"rattlebell.json version {rb['version']} != {ver}"
    for hw in BANNED_HYPE:
        assert hw not in rb_raw.lower(), f"banned hype {hw!r} in rattlebell.json"
    assert (ROOT / "MODULE.bazel").exists()
    rs = list((ROOT / "crates").rglob("*.rs")) + list((ROOT / "examples").rglob("*.rs"))
    assert not rs, f"found .rs files: {rs}"

    total = 0
    for c in CRATES:
        loc = 0
        for rt in sorted((ROOT / "crates" / c / "src").rglob("*.rt")):
            lines = rt.read_text(encoding="utf-8").splitlines()
            loc += len(lines)
            for i, line in enumerate(lines, 1):
                code = line.split("//", 1)[0]
                for tok in BANNED_RT:
                    assert tok not in code, f"banned {tok} in {rt}:{i}"
        limit = CRATE_MAX_LOC.get(c, MAX_LOC)
        assert loc <= limit, f"crates/{c} is {loc} LOC > {limit}"
        total += loc
        print(f"[ci] PASS: crates/{c:<10} {loc:>4} / {limit} LOC")

    for antt in sorted((ROOT / "crates").rglob("*.antt")):
        for line in antt.read_text(encoding="utf-8").splitlines():
            words = line.split("--", 1)[0].split()
            for tok in BANNED_ANTT:
                assert tok not in words, f"banned {tok} in {antt}"
    print(f"[ci] PASS: rattle-tls v{ver} ({total} total LOC, {len(CRATES)} crates within LOC budgets, all manifests valid, 0 banned tokens, 0 hype)")


if __name__ == "__main__":
    main()
