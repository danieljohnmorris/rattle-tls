#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check the production crypto library and its SHA-256 and X25519 refusal cases."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
CRATE = ROOT / "crates" / "crypto"
TARGET = "//crates/crypto:rattle_tls_crypto"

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
    ("x25519-base", "src/curve25519.rt", "base[0] = 9;", "base[0] = 8;"),
    ("x25519-ladder", "src/curve25519.rt", "fe_from_u64(121_665)", "fe_from_u64(121_664)"),
    ("x25519-scan", "src/curve25519.rt", "acc |= x[i];", "acc |= x[i] & 127;"),
    ("x25519-reject", "src/curve25519.rt", "if ct_is_zero_32(&shared)", "if !ct_is_zero_32(&shared)"),
    ("x25519-value", "src/curve25519.rt", "else { Some(shared) }", "else { Some(*scalar) }"),
]


# The declaration containing the AnTT error, not its (unstable) line number.
OBLIGATIONS = {
    "sha256-round-constant": "sha256_compress-loop-r-preserved",
    "sha256-initial-hash": "sha256-loop-off-init",
    "sha256-bsig0-rotation": "sha256_compress-loop-r-preserved",
    "sha256-ssig0-shift": "sha256_compress-loop-wi-preserved",
    "sha256-ch-not": "sha256_compress-loop-r-preserved",
    "sha256-schedule-tap": "sha256_compress-loop-wi-preserved",
    "sha256-length-field-offset": "sha256-loop-k-init",
    "sha256-padding-marker": "sha256-loop-k-init",
    "sha256-length-bits": "sha256-returns",
    "sha256-final-add": "sha256_compress-returns",
    "sha256-digest-byte-order": "sha256-loop-j-preserved",
    "x25519-base": "curve25519-x25519_public_key-returns",
    "x25519-ladder": "curve25519-x25519-loop-t-preserved",
    "x25519-scan": "curve25519-ct_is_zero_32-loop-i-preserved",
    "x25519-reject": "curve25519-x25519_checked-returns",
    "x25519-value": "curve25519-x25519_checked-returns",
}


def rejected(status: int, output: str, name: str, declarations: list[str]) -> bool:
    if status != 1:
        return False
    errors = [line.strip() for line in output.splitlines() if line.lstrip().startswith("ERROR:")]
    actions = (
        f"Checking the theorem of {TARGET} failed: (Exit 1):",
        f"Checking the theorem of {TARGET}.tests failed: (Exit 1):",
    )
    if (len(errors) < 2 or errors[-1] != "ERROR: Build did NOT complete successfully"
            or not all(any(a in err for a in actions) for err in errors[:-1])):
        return False
    diagnostics = re.split(r"^[ \t]*error: ", output, flags=re.M)[1:]
    count = len(diagnostics)
    found_counts = [int(m) for m in re.findall(r"^found (\d+) errors?$", output, re.M)]
    if not count or not found_counts or sum(found_counts) != count:
        return False
    for block in diagnostics:
        diagnostic, _, details = block.partition("\n")
        module = "Curve" if name.startswith("x25519-") else "Lib"
        location = re.match(rf"\s*--> crates/crypto/proofs/{module}\.antt:(\d+):\d+\n", details)
        if not location or "`grind` stopped" in block:
            return False
        mismatch = (diagnostic.startswith("computed as far as they go, the two types ")
                    and "(expected)" in diagnostic and "(found)" in diagnostic)
        # With `only`, AnTT prints the refusal below the source excerpt.
        focused = (name == "sha256-length-bits" and "under `only`" in diagnostic
                   and details.count("`grind` found no proof.") == 1
                   and "k.wrapping_mul-bits.result ≡ 8 * n % 2 ^ 64" in details)
        if module == "Curve":
            if name == "x25519-base":
                expected = mismatch and "`9` (expected)" in diagnostic and "`8` (found)" in diagnostic
            elif name in {"x25519-scan", "x25519-ladder"}:
                target = "aggregate k.args.x.now" if name == "x25519-scan" else "ladder (set"
                expected = "`cc`: the equations do not join" in details and f"to `{target}" in details
            else:
                witness = ("k.if-not-ct_is_zero_32.value" if name == "x25519-reject"
                           else "k.args.scalar.now ≡ x25519 k.args.scalar.now k.args.u_bytes.now")
                expected = ("`grind_qf` finds no proof" in diagnostic
                            and "checked k.args.scalar.now k.args.u_bytes.now" in details
                            and witness in details)
        else:
            expected = mismatch or focused or diagnostic.endswith("`grind` found no proof.")
        if not expected:
            return False
        row = int(location[1])
        if not 1 <= row <= len(declarations) or declarations[row - 1] != OBLIGATIONS[name]:
            return False
    return True


def proof_declarations(text: str) -> list[str]:
    result = []
    current = ""
    for line in text.splitlines():
        if line.startswith("pub "):
            current = line.split()[1].removeprefix("sha256-")
        result.append(current)
    return result


def digest(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def check_pin(rattle: Path, bazel: Path) -> None:
    pins = dict(line.split("=", 1) for line in (ROOT / "toolchain/pin.env").read_text().splitlines()
                if line and not line.startswith("#"))
    git = ["git", "-C", rattle]
    rev = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True, timeout=30).strip()
    if rev != pins["RATTLE_REV"]:
        raise SystemExit(f"Expected Rattle {pins['RATTLE_REV']}, found {rev}")
    if subprocess.check_output([*git, "rev-parse", "--show-prefix"], text=True, timeout=30) != "rattle/\n":
        raise SystemExit("Expected the pinned checkout's rattle/ directory")
    subprocess.run([*git, "diff", "--exit-code", "--stat", "HEAD", "--", ".."], check=True, timeout=30)
    # Include ignored files: the bootstrap binary is the only generated input.
    extras = subprocess.check_output(
        [*git, "ls-files", "--others", "--full-name", "--", "..", ":(exclude,top)rattle/build/rattle"],
        text=True, timeout=30,
    )
    if extras:
        raise SystemExit(f"Unexpected file in Rattle checkout: {extras.splitlines()[0]}")
    print(f"Rattle source {rev}", flush=True)
    for path, key in [(bazel, "BAZEL_SHA"), (rattle / "build/rattle", "RATTLE_BINARY_SHA")]:
        if not os.access(path, os.X_OK) or not path.is_file() or digest(path) != pins[key]:
            raise SystemExit(f"Missing, non-executable or wrong SHA-256: {path}")
        print(f"{key}={pins[key]}", flush=True)


def mutate(source: str, mutation: tuple[str, str, str, str]) -> str:
    name, _, old, new = mutation
    if source.count(old) != 1 or old == new:
        raise SystemExit(f"{name}: expected one live mutation site")
    return source.replace(old, new, 1)


def build(work: Path, bazel: Path, timeout: int, target: str = TARGET) -> tuple[int, str]:
    cmd = [bazel, "--batch", "--ignore_all_rc_files", f"--output_base={work.parent}/output",
           "build", "--define=checked=off", "--jobs=4", "--color=no", "--noshow_progress",
           "--aspects=//:proof_policy.bzl%require_full_proof", target]
    with subprocess.Popen(cmd, cwd=work, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, start_new_session=True) as proc:
        try:
            output, _ = proc.communicate(timeout=timeout)
        except BaseException as exc:
            # Batch mode keeps the server in this invocation's process group.
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            if isinstance(exc, subprocess.TimeoutExpired) and exc.output:
                print(exc.output.decode(errors="replace"), flush=True)
            raise
        return proc.returncode, output


def require_proof(work: Path, crate: str = "crypto") -> None:
    for step in ("theorem", "typing"):
        artifact = work / f"bazel-bin/crates/{crate}" / f"rattle_tls_{crate}.{step}"
        if not artifact.is_file() or not artifact.stat().st_size:
            raise SystemExit(f"Missing or empty proof output: {artifact}")
        print(f"{step}: {artifact.stat().st_size} bytes", flush=True)


def workspace(work: Path, rattle: Path, crates: list[str]) -> None:
    work.mkdir()
    (work / "MODULE.bazel").write_text(
        'bazel_dep(name = "rattle")\n'
        f'local_path_override(module_name = "rattle", path = {json.dumps(str(rattle))})\n'
    )
    (work / "BUILD.bazel").touch()
    shutil.copyfile(ROOT / "scripts/proof_policy.bzl", work / "proof_policy.bzl")
    for name in crates:
        shutil.copytree(ROOT / "crates" / name, work / "crates" / name)


def verify(work: Path, rattle: Path, bazel: Path, negative: bool) -> None:
    workspace(work, rattle, ["crypto"])
    package = work / "crates/crypto"
    modules = {"sha256": "Lib", "curve25519": "Curve"}

    def positive(label: str) -> None:
        hashes = " ".join(f"{key}.rt={digest(package / 'src' / (key + '.rt'))}" for key in modules)
        print(f"{label}: {TARGET} {hashes}", flush=True)
        status, output = build(work, bazel, 2100)
        print(output, flush=True)
        if status:
            raise SystemExit(f"{label}: proof build failed ({status})")
        require_proof(work)

    positive("baseline")
    if not negative:
        return
    declarations = {f"src/{key}.rt": proof_declarations((package / f"proofs/{module}.antt").read_text())
                    for key, module in modules.items()}
    if (len(MUTATIONS) != 16 or sum(m[1] == "src/sha256.rt" for m in MUTATIONS) != 11
            or len({m[1:] for m in MUTATIONS}) != len(MUTATIONS)
            or {m[0] for m in MUTATIONS} != OBLIGATIONS.keys()):
        raise SystemExit("Incomplete SHA-256 or X25519 control set")
    for mutation in MUTATIONS:
        name, rel, _, _ = mutation
        if rel not in declarations:
            raise SystemExit(f"Unexpected mutation file: {rel}")
        path = package / rel
        source = path.read_text()
        path.write_text(mutate(source, mutation))
        print(f"{name}: {path.name}={digest(path)}", flush=True)
        start = time.monotonic()
        try:
            status, output = build(work, bazel, 300)
        finally:
            path.write_text(source)
        if not rejected(status, output, name, declarations[rel]):
            print(output, flush=True)
            raise SystemExit(f"{name}: expected a specific theorem rejection, got exit {status}")
        print(f"{name}: refused in {OBLIGATIONS[name]} ({time.monotonic() - start:.1f}s)", flush=True)
    positive("restored")
    print(f"Verified {len(MUTATIONS)} refusals and restored production proof")


def terminate(signum, _frame):
    raise SystemExit(128 + signum)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rattle", type=Path, default=os.environ.get("RATTLE_DIR", ROOT / ".rattle/rattle"))
    parser.add_argument("--bazel", type=Path, default=os.environ.get("BAZEL", ROOT / "build/downloads/bazel"))
    parser.add_argument("--negative", action="store_true")
    args = parser.parse_args()
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, terminate)
    rattle, bazel = args.rattle.resolve(), args.bazel.resolve()
    check_pin(rattle, bazel)
    with tempfile.TemporaryDirectory(prefix="rattle-sha256-") as tmp:
        verify(Path(tmp) / "workspace", rattle, bazel, args.negative)


if __name__ == "__main__":
    main()
