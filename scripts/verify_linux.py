#!/usr/bin/env python3
"""Check the production libraries and standalone kernels with upstream Linux rules."""

import argparse
import shutil
import signal
import subprocess
import tempfile
from pathlib import Path

from build import TLS_CRATES
from prove import ROOT, SUITES, check_inventory, mutations, rejected_goal
from prove_crypto import check_pin

BAZEL = ROOT / 'build/downloads/bazel'
RATTLE = ROOT / '.rattle/rattle'
LIBRARIES = ('core', 'crypto', 'sig', 'x509')
POLICY = '--aspects=//:proof_policy.bzl%require_full_proof'


def kernel(work: Path, name: str, source: str, proof: Path) -> str:
    package = work / name
    (package / 'src').mkdir(parents=True)
    (package / 'proofs').mkdir()
    (package / 'src/main.rt').write_text(source)
    shutil.copyfile(proof, package / 'proofs/Lib.antt')
    (package / 'BUILD.bazel').write_text(
        'load("@rattle//bazel:rules.bzl", "rattle_binary")\n'
        f'rattle_binary(name = "{name}")\n'
    )
    return f'//{name}:{name}'


def require_proof(package: Path, crate: str) -> None:
    # A code-only library also builds successfully. Require the actual proof actions.
    for step in ('theorem', 'typing'):
        output = package / f'{crate}.{step}'
        if not output.is_file() or not output.stat().st_size:
            raise SystemExit(f'Missing or empty {step} output for {crate}')
    print(f'{crate}: theorem and typing passed', flush=True)


def libraries(library: str | None) -> list[str]:
    if library is None:
        return list(LIBRARIES)
    # build.py already lists the crates in dependency order.
    needed = {f'rattle_tls_{library}'}
    for crate, _, deps in reversed(TLS_CRATES):
        if crate in needed:
            needed.update(deps)
    return [name for name in LIBRARIES if f'rattle_tls_{name}' in needed]


def terminate(signum, _frame):
    raise SystemExit(128 + signum)


def verify(work: Path, bazel: list[str], library: str | None) -> None:
    # Use the official tests/outside layout. No async runtime or fork is needed.
    (work / 'MODULE.bazel').write_text(
        'bazel_dep(name = "rattle")\n'
        f'local_path_override(module_name = "rattle", path = "{RATTLE}")\n'
    )
    cmd = bazel + ['build', '--define=checked=off',
           '--jobs=4', '--color=no', '--noshow_progress']
    (work / 'BUILD.bazel').touch()
    shutil.copyfile(ROOT / 'scripts/proof_policy.bzl', work / 'proof_policy.bzl')
    targets = []
    for name in libraries(library):
        crate = ROOT / 'crates' / name
        if not (crate / 'proofs/Lib.antt').is_file():
            raise SystemExit(f'Missing proofs for {name}')
        shutil.copytree(crate, work / 'crates' / name)
        targets.append(f'//crates/{name}:rattle_tls_{name}')
    print('Production library proofs:', *targets, flush=True)
    subprocess.run(cmd + [POLICY, *targets], cwd=work, check=True)
    for target in targets:
        package, crate = target.removeprefix('//').split(':')
        require_proof(work / 'bazel-bin' / package, crate)
    if library:
        return

    # Analysis must reject even a library that would still emit a partial theorem.
    with (work / 'crates/x509/BUILD.bazel').open('a') as build:
        build.write('\nrattle_library(name = "excluded_laws", unproved = ["laws"])\n')
        build.write('rattle_library(name = "alternate_root", root = "src/laws.rt")\n')
    alternate = subprocess.run(cmd + [POLICY, '--nobuild', '//crates/x509:alternate_root'],
                               cwd=work, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if alternate.returncode != 1 or 'alternate_root must prove its own src/lib.rt' not in alternate.stdout:
        raise SystemExit(f'{alternate.stdout}\nExpected rejection of alternate X.509 root')
    print('Rejected alternate X.509 root at analysis time', flush=True)
    exclusion = subprocess.run(cmd + [POLICY, '--nobuild', '//crates/x509:excluded_laws'],
                               cwd=work, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if exclusion.returncode != 1 or 'excluded_laws must not exclude modules' not in exclusion.stdout:
        raise SystemExit(f'{exclusion.stdout}\nExpected rejection of excluded X.509 laws')
    print('Rejected excluded X.509 module at analysis time', flush=True)

    check_inventory()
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
    signal.signal(signal.SIGTERM, terminate)
    check_pin(RATTLE, BAZEL)
    with tempfile.TemporaryDirectory(dir=ROOT / 'build') as temp:
        work = Path(temp) / 'workspace'
        work.mkdir()
        # Share disk outputs across checks, but don't leave a server holding the
        # temporary workspace lock if the contributor cancels a build.
        bazel = [str(BAZEL), '--batch', '--ignore_all_rc_files', f'--output_base={temp}/output']
        verify(work, bazel, args.library)
