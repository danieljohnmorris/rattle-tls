#!/usr/bin/env python3
"""Run standalone AnTT specification proofs and a negative mutation check against official antt."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SPECS_DIR = ROOT / "specs"
BANNED_PROOF_RE = re.compile(r"\b(axiom|postulate|sorry|admit)\b")

NEGATIVE_MUTATION = (
    "fatal_alert_allows_app_data",
    "on_fatal_alert _ = 7",
    "on_fatal_alert _ = 6",
)


def find_antt() -> Path:
    env_antt = os.environ.get("ANTT")
    if env_antt and Path(env_antt).is_file():
        return Path(env_antt)
    for cand in (
        ROOT / ".rattle" / "antt" / "target" / "release" / "antt",
        ROOT.parent / "rattle" / "antt" / "target" / "release" / "antt",
    ):
        if cand.is_file():
            return cand
    raise SystemExit("error: official antt binary not found (set ANTT or build .rattle/antt)")


def run_antt(antt_bin: Path, target_dir: Path, cache_dir: Path) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["ANTT_CACHE_DIR"] = str(cache_dir)
    return subprocess.run(
        [str(antt_bin), "check", "--no-cache", str(target_dir)],
        capture_output=True,
        text=True,
        env=env,
    )


def main() -> int:
    antt_bin = find_antt()
    lib_antt = SPECS_DIR / "Lib.antt"
    src = lib_antt.read_text(encoding="utf-8")
    if json.loads((SPECS_DIR / "antt-project.json").read_text()).get("axioms"):
        raise SystemExit("Standalone specifications must not allow axioms")
    for path in SPECS_DIR.rglob("*.antt"):
        if BANNED_PROOF_RE.search(path.read_text()):
            raise SystemExit(f"Disallowed proof declaration in {path}")

    with tempfile.TemporaryDirectory(prefix="rt-antt-check-") as td:
        cache_dir = Path(td) / "cache"
        cache_dir.mkdir(parents=True, exist_ok=True)

        # 1. Positive proof check
        proc = run_antt(antt_bin, SPECS_DIR, cache_dir)
        out = (proc.stdout or "") + (proc.stderr or "")
        summary_lines = [ln for ln in out.splitlines() if "specs/Lib.antt" in ln or "rattle_tls_specs" in ln or "error" in ln.lower() or "warning:" in ln.lower()]
        for ln in summary_lines:
            print(ln)
        if proc.returncode != 0:
            print("[antt-specs] FAIL: antt check returned non-zero", file=sys.stderr)
            return 1
        if not re.search(r"Lib\.antt: [1-9]\d* declaration\(s\) admitted, 0 rejected, 0 with holes", out) or "warning:" in out.lower():
            print("[antt-specs] FAIL: expected '0 rejected, 0 with holes' with 0 warnings", file=sys.stderr)
            return 1

        # 2. Negative mutation proof check (must be rejected by AnTT)
        mut_name, old, new = NEGATIVE_MUTATION
        if src.count(old) != 1:
            raise SystemExit(f"Missing or ambiguous mutation: {mut_name}")
        mut_root = Path(td) / "mut_repo"
        mut_specs = mut_root / "specs"
        shutil.copytree(SPECS_DIR, mut_specs)
        rattle_link = ROOT / ".rattle"
        if rattle_link.exists():
            os.symlink(rattle_link.resolve(), mut_root / ".rattle")
        else:
            os.symlink((ROOT.parent / "rattle").resolve(), mut_root / ".rattle")
        (mut_specs / "Lib.antt").write_text(src.replace(old, new, 1), encoding="utf-8")

        mut_proc = run_antt(antt_bin, mut_specs, cache_dir / "mut")
        diagnostic = mut_proc.stdout + mut_proc.stderr
        if (mut_proc.returncode <= 0 or "fatal_alert_closes_app_data" not in diagnostic
                or not re.search(r"Lib\.antt: \d+ declaration\(s\) admitted, 1 rejected, 0 with holes", diagnostic)):
            print(diagnostic, file=sys.stderr)
            print(f"[antt-specs] FAIL: expected rejection of {mut_name}", file=sys.stderr)
            return 1
        print(f"[antt-specs] PASS: negative mutation '{mut_name}' rejected by official AnTT (exit {mut_proc.returncode})")

    print("[antt-specs] PASS: all standalone rattle-tls AnTT specs verified (0 rejected, 0 holes, 0 axioms)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
