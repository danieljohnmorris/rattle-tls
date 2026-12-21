#!/usr/bin/env python3
# Copyright 2026 Daniel Morris
# SPDX-License-Identifier: Apache-2.0
"""Cross-target fast incremental + whole-graph build driver for `rattle-tls`."""

import argparse
import os
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RATTLE = Path(os.environ.get("RATTLE_ROOT", "/Users/dan/code/rattle"))
ASYNC_ROOT = Path(os.environ.get("RATTLE_ASYNC_ROOT", "/Users/dan/code/rattle-async"))
LIBRARY_CRATES = "core,os,access,heap,global,alloc,std"
STD_ORDER = ["core", "os", "global", "access", "alloc", "heap", "std"]

ASYNC_CRATES = [
    ("rattle_async_core", "core/src/lib.rt", ["core", "std"]),
    ("rattle_async_sync", "sync/src/lib.rt", ["core", "os", "std", "rattle_async_core"]),
    ("rattle_async_channels", "channels/src/lib.rt", ["core", "os", "std", "rattle_async_core"]),
    ("rattle_async_metrics", "metrics/src/lib.rt", ["core", "os", "std", "rattle_async_core"]),
    ("rattle_async_executor", "executor/src/lib.rt", ["core", "os", "std", "rattle_async_core", "rattle_async_sync", "rattle_async_metrics"]),
    ("rattle_async_sim", "sim/src/lib.rt", ["core", "os", "std", "rattle_async_core", "rattle_async_sync", "rattle_async_executor"]),
    ("rattle_async_sim_net", "sim_net/src/lib.rt", ["core", "os", "std", "rattle_async_core", "rattle_async_sim"]),
    ("rattle_async_io", "io/src/lib.rt", ["core", "os", "std", "rattle_async_core"]),
    ("rattle_async_reactor", "reactor/src/lib.rt", ["core", "os", "std", "rattle_async_core"]),
    ("rattle_async_net", "net/src/lib.rt", ["core", "os", "std", "rattle_async_core", "rattle_async_reactor"]),
    ("rattle_async_dns", "dns/src/lib.rt", ["core", "os", "std", "rattle_async_core", "rattle_async_reactor", "rattle_async_net"]),
    ("rattle_async_fs", "fs/src/lib.rt", ["core", "os", "std", "rattle_async_core", "rattle_async_sync", "rattle_async_executor", "rattle_async_reactor", "rattle_async_net"]),
    ("rattle_async", "rattle_async/src/lib.rt", [
        "core", "os", "std", "rattle_async_core", "rattle_async_sync", "rattle_async_channels",
        "rattle_async_metrics", "rattle_async_executor", "rattle_async_sim", "rattle_async_sim_net",
        "rattle_async_io", "rattle_async_reactor", "rattle_async_net", "rattle_async_dns", "rattle_async_fs",
    ]),
]

TLS_CRATES = [
    ("rattle_tls_core", "core/src/lib.rt", ["core", "std"]),
    ("rattle_tls_wire", "wire/src/lib.rt", ["core", "std", "rattle_tls_core"]),
    ("rattle_tls_aes", "aes/src/lib.rt", ["core", "std"]),
    ("rattle_tls_crypto", "crypto/src/lib.rt", ["core", "std"]),
    ("rattle_tls_kdf", "kdf/src/lib.rt", ["core", "std", "rattle_tls_crypto"]),
    ("rattle_tls_mlkem", "mlkem/src/lib.rt", ["core", "std", "rattle_tls_crypto"]),
    ("rattle_tls_p256", "p256/src/lib.rt", ["core", "std", "rattle_tls_crypto"]),
    ("rattle_tls_sig", "sig/src/lib.rt", ["core", "std", "rattle_tls_crypto"]),
    ("rattle_tls_x509", "x509/src/lib.rt", ["core", "os", "std", "rattle_tls_core", "rattle_tls_crypto", "rattle_tls_sig"]),
    ("rattle_tls_record", "record/src/lib.rt", ["core", "os", "std", "rattle_tls_core", "rattle_tls_aes", "rattle_tls_crypto", "rattle_tls_kdf", "rattle_tls_p256", "rattle_tls_x509"]),
    ("rattle_tls_handshake", "handshake/src/lib.rt", ["core", "os", "std", "rattle_async_core", "rattle_tls_core", "rattle_tls_wire", "rattle_tls_aes", "rattle_tls_crypto", "rattle_tls_kdf", "rattle_tls_mlkem", "rattle_tls_p256", "rattle_tls_x509", "rattle_tls_record"]),
    ("rattle_tls", "tls/src/lib.rt", ["core", "os", "std", "rattle_async_core", "rattle_tls_core", "rattle_tls_wire", "rattle_tls_aes", "rattle_tls_crypto", "rattle_tls_kdf", "rattle_tls_mlkem", "rattle_tls_p256", "rattle_tls_sig", "rattle_tls_x509", "rattle_tls_record", "rattle_tls_handshake"]),
]


def compile_crate(rattle_bin: Path, cwd: Path, name: str, root_rt: Path, deps: list[str], dirs: dict[str, Path], out_dir: Path, threads: int) -> None:
    newest = max(p.stat().st_mtime for p in root_rt.parent.rglob("*.rt"))
    cif, crtc, cmir = out_dir / f"{name}.interface", out_dir / f"{name}.rtc", out_dir / f"{name}.mir"
    if cif.exists() and crtc.exists() and cmir.exists() and cmir.stat().st_mtime >= newest:
        return
    dep_flags = []
    for d in deps:
        dd = dirs[d]
        dep_flags += ["--interface", str(dd / f"{d}.interface"), "--codegen-interface", str(dd / f"{d}.rtc")]
    subprocess.run([str(rattle_bin), "interface", "--library-crates", LIBRARY_CRATES, "--threads", str(threads),
                    "--crate-name", name, "--output", str(cif), "--codegen-output", str(crtc),
                    *dep_flags, str(root_rt.resolve())], cwd=cwd, check=True)
    subprocess.run([str(rattle_bin), "mir", "--library-crates", LIBRARY_CRATES, "--threads", str(threads),
                    "--crate-name", name, "--output", str(cmir), *dep_flags, str(root_rt.resolve())], cwd=cwd, check=True)


def build_fast_arm64(entry: Path, output: Path, target: str, layers: str, rattle_root: Path, rattle_bin: Path, threads: int, o3: bool = False) -> None:
    std_cache = ASYNC_ROOT / "build" / "stdlib-cache"
    async_mir = ASYNC_ROOT / "build" / "fast-mir"
    work = ROOT / "build" / "fast-mir"
    work.mkdir(parents=True, exist_ok=True)
    cwd = rattle_root / "rattle"
    t0 = time.monotonic()

    dirs: dict[str, Path] = {c: std_cache for c in STD_ORDER}
    mirs = [str(std_cache / f"{c}.mir") for c in STD_ORDER]

    if layers == "full":
        for name, rel, deps in ASYNC_CRATES:
            compile_crate(rattle_bin, cwd, name, ASYNC_ROOT / "crates" / rel, deps, dirs, async_mir, threads)
            dirs[name] = async_mir
            mirs.append(str(async_mir / f"{name}.mir"))
        tls_list = TLS_CRATES
    else:
        tls_list = TLS_CRATES[:10]  # core..record KATs (no async dep needed)

    for name, rel, deps in tls_list:
        compile_crate(rattle_bin, cwd, name, ROOT / "crates" / rel, deps, dirs, work, threads)
        dirs[name] = work
        mirs.append(str(work / f"{name}.mir"))

    app_deps = ["core", "os", "std"] + ([c[0] for c in ASYNC_CRATES] if layers == "full" else []) + [c[0] for c in tls_list]
    dep_flags = []
    for d in app_deps:
        dd = dirs[d]
        dep_flags += ["--interface", str(dd / f"{d}.interface"), "--codegen-interface", str(dd / f"{d}.rtc")]

    app_name = entry.stem
    app_mir = work / f"{app_name}-{target}.mir"
    subprocess.run([str(rattle_bin), "mir", "--library-crates", LIBRARY_CRATES, "--threads", str(threads),
                    "--crate-name", app_name, "--output", str(app_mir), *dep_flags, str(entry.resolve())], cwd=cwd, check=True)
    mirs.append(str(app_mir))
    output.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run([str(rattle_bin), "arm64-link", "--unproved", "--target", target, "--crate-name", app_name,
                    "--output", str(output.resolve()), *mirs], cwd=cwd, check=True)
    print(f"[build:fast] {app_name} -> {output} ({output.stat().st_size:,} bytes in {time.monotonic() - t0:.2f}s, target={target})")


def build_whole(entry: Path, output: Path, target: str, layers: str, rattle_root: Path, rattle_bin: Path, threads: int, o3: bool = False, *, upstream: bool = False) -> None:
    cwd = rattle_root / "rattle"
    lib = cwd / "library"
    t0 = time.monotonic()
    output.parent.mkdir(parents=True, exist_ok=True)
    specs = [
        f"core={lib / 'core/src/lib.rt'}",
        f"os={lib / 'os/src/lib.rt'},core",
        f"global={lib / 'global/src/lib.rt'},core",
        f"access={lib / 'access/src/lib.rt'},core,os",
        f"alloc={lib / 'alloc/src/lib.rt'},core,global",
        f"heap={lib / 'heap/src/lib.rt'},core,os,access,alloc",
        f"std={lib / 'std/src/lib.rt'},core,os,access,heap,global,alloc",
    ]
    crates = ([(n, ASYNC_ROOT / "crates" / r, d) for n, r, d in ASYNC_CRATES] if layers == "full" else [])
    crates += [(n, ROOT / "crates" / r, d) for n, r, d in (TLS_CRATES if layers == "full" else TLS_CRATES[:10])]
    for name, root_rt, deps in crates:
        specs.append(f"{name}={root_rt.resolve()},{','.join(deps)}")
    app_deps = ["core", "os", "std"] + [c[0] for c in crates]
    specs.append(f"{entry.stem}={entry.resolve()},{','.join(app_deps)}")
    cmd = [
        str(rattle_bin), "build", "--unproved", *([] if upstream else ["--target", target]),
        "--crate-name", entry.stem, "--output", str(output.resolve()),
        "--threads", str(threads), "--library-crates", LIBRARY_CRATES,
    ]
    if o3:
        cmd.append("-O3")
    cmd.extend(specs)
    subprocess.run(cmd, cwd=cwd, check=True)
    print(f"[build:whole{'-O3' if o3 else ''}] {entry.stem} -> {output} ({output.stat().st_size:,} bytes in {time.monotonic() - t0:.2f}s, target={target})")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("entry", type=Path)
    ap.add_argument("--upstream", action="store_true", help="Use the pinned Linux CLI under .rattle/")
    ap.add_argument("--target", default="arm64-macos", choices=["arm64-macos", "aarch64-linux", "x86_64-linux"])
    ap.add_argument("--layers", default="full", choices=["crypto", "full"])
    ap.add_argument("-o", "--output", type=Path, required=True)
    ap.add_argument("-j", "--threads", type=int, default=8)
    ap.add_argument("--o3", action="store_true")
    args = ap.parse_args()
    if args.upstream:
        if args.layers != "crypto" or args.target != "x86_64-linux":
            ap.error("--upstream requires --layers crypto --target x86_64-linux")
        root = ROOT / ".rattle"
        build_whole(args.entry, args.output, args.target, args.layers, root, root / "rattle/build/rattle",
                    args.threads, args.o3, upstream=True)
        return
    rattle_bin = DEFAULT_RATTLE / "build" / "rattle"
    if not args.o3 and args.target in ("arm64-macos", "aarch64-linux"):
        build_fast_arm64(args.entry, args.output, args.target, args.layers, DEFAULT_RATTLE, rattle_bin, args.threads)
    else:
        build_whole(args.entry, args.output, args.target, args.layers, DEFAULT_RATTLE, rattle_bin, args.threads, args.o3)


if __name__ == "__main__":
    main()
