#!/usr/bin/env python3
"""Exercise candidate sources in separate Bazel modules, not the monorepo."""

import argparse
import hashlib
import re
import shutil
import signal
import subprocess
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def compatible(requirement: str, version: str) -> bool:
    """The seeds use three-part caret requirements. The first nonzero part is fixed."""
    number = r'(?:0|[1-9][0-9]*)'
    if not re.fullmatch(rf'\^{number}\.{number}\.{number}', requirement):
        return False
    floor = tuple(map(int, requirement[1:].split('.')))
    current = tuple(map(int, version.split('.')))
    fixed = 1 if floor[0] else 2 if floor[1] else 3
    return current >= floor and current[:fixed] == floor[:fixed]


def stage_seed(work: Path, name: str, version: str) -> None:
    source = ROOT / 'crates' / name
    manifest = tomllib.loads((source / 'Seed.toml').read_text())
    seed = manifest['seed']
    if seed['name'] != f'rattle_tls_{name}' or seed['kind'] != 'lib' or seed['version'] != version:
        raise ValueError(f'Expected rattle_tls_{name} library at {version}')
    deps = manifest['dependencies']
    if not isinstance(deps, dict):
        raise ValueError(f'Expected a [dependencies] table for {name}')
    if name == 'crypto':
        if deps:
            raise ValueError(f'Unexpected crypto dependencies: {deps}')
    elif deps.keys() != {'rattle_tls_crypto'} or not compatible(deps['rattle_tls_crypto'], version):
        raise ValueError(f'{name} must depend only on compatible rattle_tls_crypto {version}, got {deps}')
    dest = work / name
    shutil.copytree(source, dest)
    (dest / 'MODULE.bazel').write_text(
        f'module(name = "rattle_tls_{name}")\nbazel_dep(name = "rattle")\n'
        + ''.join(f'bazel_dep(name = "{dep}")\n' for dep in deps)
    )


def run(work: Path, name: str, fixtures: Path | None) -> None:
    app = work / 'app'
    app.mkdir()
    version = tomllib.loads((ROOT / 'Seed.toml').read_text())['seed']['version']
    for seed in ('crypto', name):
        stage_seed(work, seed, version)
    # Only the seed under test is visible to the consumer. Crypto is transitive.
    (app / 'MODULE.bazel').write_text(
        'bazel_dep(name = "rattle")\n'
        f'bazel_dep(name = "rattle_tls_{name}")\n'
        f'local_path_override(module_name = "rattle", path = "{ROOT}/.rattle/rattle")\n'
        f'local_path_override(module_name = "rattle_tls_{name}", path = "../{name}")\n'
        'local_path_override(module_name = "rattle_tls_crypto", path = "../crypto")\n'
    )
    programs = {f'{name}_demo': ROOT / 'examples' / name / 'src/main.rt'}
    if name == 'sig':
        programs['test_sig'] = ROOT / 'tests/test_sig.rt'
        (app / 'tests/fixtures').mkdir(parents=True)
        vectors = (ROOT / 'tests/fixtures/signatures.txt').read_bytes()
        if hashlib.sha256(vectors).hexdigest() != '2482b4fc47b9945a4903e1877c73bf0093f51859129e6b0620d7bcf04c70ca37':
            raise ValueError('Signature fixture changed. Check its provenance and reference results.')
        (app / 'tests/fixtures/signatures.txt').write_bytes(vectors)
    for target, source in programs.items():
        package = app / target
        (package / 'src').mkdir(parents=True)
        shutil.copyfile(source, package / 'src/main.rt')
        (package / 'BUILD.bazel').write_text(
            'load("@rattle//bazel:rules.bzl", "rattle_binary")\n'
            f'rattle_binary(name = "{target}", proved = False, '  # Runtime checks only.
            f'deps = ["@rattle//library/std", "@rattle_tls_{name}//:rattle_tls_{name}"])\n'
        )
    subprocess.run([ROOT / 'build/downloads/bazel', '--batch', '--ignore_all_rc_files',
                    f'--output_base={work}/output', 'build', '--jobs=4',
                    *(f'//{target}:{target}' for target in programs)], cwd=app, check=True)
    for target in programs:
        subprocess.run([app / 'bazel-bin' / target / target], cwd=fixtures or app, check=True)

    if name == 'sig':
        # A repeated first group preserves the verdict totals but drops P-256.
        lines = vectors.splitlines(keepends=True)
        lines[3:6] = lines[:3]
        (app / 'tests/fixtures/signatures.txt').write_bytes(b''.join(lines))
        result = subprocess.run([app / 'bazel-bin/test_sig/test_sig'], cwd=app,
                                text=True, stdout=subprocess.PIPE)
        if result.returncode != 1 or 'Unexpected signature fixture at line 4' not in result.stdout:
            raise SystemExit(f'Expected rejection of a repeated signature group: {result.stdout}')
        print('Rejected duplicate signature group with unchanged verdict totals')


def terminate(signum, _frame):
    raise SystemExit(128 + signum)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('name', choices=['sig', 'mlkem'])
    parser.add_argument('--fixtures', type=Path)
    args = parser.parse_args()
    if (args.name == 'mlkem') != (args.fixtures is not None):
        parser.error('Only mlkem needs --fixtures. Run bash scripts/test_mlkem.sh.')
    signal.signal(signal.SIGTERM, terminate)
    with tempfile.TemporaryDirectory(dir=ROOT / 'build') as temp:
        run(Path(temp), args.name, args.fixtures)
