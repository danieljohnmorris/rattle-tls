#!/usr/bin/env python3
"""Check the production libraries and standalone kernels with upstream Linux rules."""

import argparse
import shutil
import subprocess
import tempfile
from pathlib import Path

from prove import ROOT, SUITES, mutations, rejected_goal

BAZEL = ROOT / 'build/downloads/bazel'
RATTLE = ROOT / '.rattle/rattle'
LIBRARIES = ('core', 'crypto', 'sig', 'x509')


def kernel(work: Path, name: str, source: str, proof: Path) -> str:
    package = work / name
    (package / 'src').mkdir(parents=True)
    (package / 'proofs').mkdir()
    (package / 'src/main.rt').write_text(source)
    shutil.copyfile(proof, package / 'proofs/Lib.antt')
    (package / 'BUILD.bazel').write_text(
        'load("@rattle//bazel:rules.bzl", "rattle_binary")\n'
        f'rattle_binary(name = "{name}", uses_core = False)\n'
    )
    return f'//{name}:{name}'


def verify(work: Path, library: str | None) -> None:
    # Use the official tests/outside layout. No async runtime or fork is needed.
    (work / 'MODULE.bazel').write_text(
        'bazel_dep(name = "rattle")\n'
        f'local_path_override(module_name = "rattle", path = "{RATTLE}")\n'
    )
    cmd = [str(BAZEL), '--max_idle_secs=30', 'build', '--define=checked=off',
           '--jobs=4', '--color=no', '--noshow_progress']
    targets = []
    for name in LIBRARIES:
        crate = ROOT / 'crates' / name
        if not (crate / 'proofs/Lib.antt').is_file():
            raise SystemExit(f'Missing proofs for {name}')
        shutil.copytree(crate, work / 'crates' / name)
        if not library or name == library:
            targets.append(f'//crates/{name}:rattle_tls_{name}')
    print('Production library proofs:', *targets, flush=True)
    subprocess.run(cmd + targets, cwd=work, check=True)
    if library:
        return

    for suite, cfg in SUITES.items():
        name = cfg['crate_name']
        target = kernel(work, name, cfg['source'].read_text(), cfg['proof'])
        subprocess.run(cmd + [target], cwd=work, check=True)
        subprocess.run([work / 'bazel-bin' / name / name], check=True)
        print(f'{suite}: kernel verdict and execution passed', flush=True)
        for label, mutated, function in mutations(cfg):
            negative = 'neg_' + label.replace('-', '_')
            target = kernel(work, negative, mutated, cfg['proof'])
            result = subprocess.run(cmd + [target], cwd=work, text=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            if (result.returncode != 1 or not rejected_goal(result.stdout, function)
                    or (work / 'bazel-bin' / negative / negative).exists()):
                raise SystemExit(f'{result.stdout}\nExpected an open goal for {function} ({label})')
            print(f'{suite}: rejected {label} in {function}', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--library', choices=LIBRARIES, help='Check just this library and dependencies')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=ROOT / 'build') as temp:
        verify(Path(temp), args.library)
