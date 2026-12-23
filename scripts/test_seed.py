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

from prove_crypto import check_pin

ROOT = Path(__file__).resolve().parent.parent
# Expected direct edges. Validate the whole closure before exposing it to Bazel.
DEPENDENCIES = {
    'crypto': (),
    'core': (),
    'sig': ('crypto',),
    'mlkem': ('crypto',),
    'x509': ('core', 'crypto', 'sig'),
}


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
    expected = {f'rattle_tls_{dep}' for dep in DEPENDENCIES[name]}
    if deps.keys() != expected or not all(isinstance(req, str) and compatible(req, version)
                                         for req in deps.values()):
        raise ValueError(f'Expected {name} dependencies {sorted(expected)} compatible with {version}, got {deps}')
    dest = work / name
    shutil.copytree(source, dest)
    (dest / 'MODULE.bazel').write_text(
        f'module(name = "rattle_tls_{name}")\nbazel_dep(name = "rattle")\n'
        + ''.join(f'bazel_dep(name = "{dep}")\n' for dep in deps)
    )


def check_provider(audit: dict, crypto: Path) -> None:
    """Require both key-generation and both checked-exchange calls in the paired seed."""
    if (audit['seed_name'] != 'rattle_tls_mlkem' or audit['policy_level'] != 'used_functional'
            or audit['passed'] is not True or audit['violations'] != []):
        raise ValueError(f'Expected a clean ML-KEM used_functional audit: {audit}')
    dep, = audit['dependencies']
    if dep['name'] != 'rattle_tls_crypto' or Path(dep['source_dir']).resolve() != crypto.resolve():
        raise ValueError(f'Expected the unpacked crypto provider at {crypto}')
    calls = dep['called_fns']
    sites = {(c['file'], c['line']) for c in calls}
    if (len(sites) != 4 or any(c['functionally_verified'] is not True or c['file'] != 'src/kem.rt' for c in calls)
            or sorted(c['fn_name'] for c in calls) != ['x25519_checked'] * 2 + ['x25519_public_key'] * 2):
        raise ValueError(f'Expected four verified X25519 provider calls: {calls}')


def stage_certificates(app: Path) -> None:
    """Pin both names and contents, including the set of profiles, before running consumers."""
    folder = Path('tests/fixtures/x509')
    inventory = []
    for path in sorted((ROOT / folder).glob('*/*.pem')):
        data = path.read_bytes()
        relative = path.relative_to(ROOT / folder)
        inventory.append(f'{hashlib.sha256(data).hexdigest()}  {relative}\n')
        dest = app / folder / relative
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
    if not inventory or ''.join(inventory) != (ROOT / folder / 'SHA256SUMS').read_text():
        raise ValueError('X.509 fixture inventory changed. Check provenance and reference results.')


def check_profiles(app: Path, output: str) -> None:
    expected = sorted(p.stem for p in (app / 'tests/fixtures/x509/profiles').glob('*.pem'))
    checked = sorted(re.findall(r'^Checked profile: (.+)$', output, re.MULTILINE))
    if not expected or checked != expected:
        raise ValueError(f'Expected certificate profiles {expected}, checked {checked}')


def run(work: Path, name: str, fixtures: Path | None) -> None:
    app = work / 'app'
    app.mkdir()
    version = tomllib.loads((ROOT / 'Seed.toml').read_text())['seed']['version']
    seeds = (*DEPENDENCIES[name], name)
    for seed in seeds:
        stage_seed(work, seed, version)
    # A path override resolves a module without making it visible to the consumer.
    (app / 'MODULE.bazel').write_text(
        'bazel_dep(name = "rattle")\n'
        f'bazel_dep(name = "rattle_tls_{name}")\n'
        f'local_path_override(module_name = "rattle", path = "{ROOT}/.rattle/rattle")\n'
        + ''.join(f'local_path_override(module_name = "rattle_tls_{seed}", path = "../{seed}")\n'
                  for seed in seeds)
    )
    programs = {f'{name}_demo': ROOT / 'examples' / name / 'src/main.rt'}
    if name == 'sig':
        programs['test_sig'] = ROOT / 'tests/test_sig.rt'
        (app / 'tests/fixtures').mkdir(parents=True)
        vectors = (ROOT / 'tests/fixtures/signatures.txt').read_bytes()
        if hashlib.sha256(vectors).hexdigest() != '2482b4fc47b9945a4903e1877c73bf0093f51859129e6b0620d7bcf04c70ca37':
            raise ValueError('Signature fixture changed. Check its provenance and reference results.')
        (app / 'tests/fixtures/signatures.txt').write_bytes(vectors)
    elif name == 'x509':
        stage_certificates(app)
        for suite in ('test_x509_chains', 'test_x509_profiles'):
            programs[suite] = ROOT / f'tests/{suite}.rt'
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
        binary = app / 'bazel-bin' / target / target
        if target == 'test_x509_profiles':
            result = subprocess.run([binary], cwd=app, text=True, stdout=subprocess.PIPE)
            print(result.stdout, end='')
            result.check_returncode()
            check_profiles(app, result.stdout)
        else:
            subprocess.run([binary], cwd=fixtures or app, check=True)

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
    elif name == 'x509':
        def expect_rejection(message: str) -> None:
            result = subprocess.run([app / 'bazel-bin/x509_demo/x509_demo'], cwd=app,
                                    text=True, stdout=subprocess.PIPE)
            if result.returncode != 1 or message not in result.stdout:
                raise SystemExit(f'Expected exit 1 and {message!r}, got {result.returncode}: {result.stdout}')

        certs = app / 'tests/fixtures/x509/profiles'
        root = certs / 'p384-root.pem'
        original = root.read_bytes()
        # A bundle loader could count one successful insertion despite two decoded blocks.
        root.write_bytes(original + b'\n-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n')
        expect_rejection('Expected one trust anchor')
        print('Rejected extra invalid DER in the trust anchor file')
        root.write_bytes(original)
        shutil.copyfile(certs / 'p384-leaf.pem', certs / 'p384-intermediate.pem')
        expect_rejection('Server chain rejected')
        print('Rejected repeated leaf in place of the intermediate')


def terminate(signum, _frame):
    raise SystemExit(128 + signum)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('name', choices=['sig', 'mlkem', 'x509'])
    parser.add_argument('--fixtures', type=Path)
    args = parser.parse_args()
    if (args.name == 'mlkem') != (args.fixtures is not None):
        parser.error('Only mlkem needs --fixtures. Run bash scripts/test_mlkem.sh.')
    signal.signal(signal.SIGTERM, terminate)
    check_pin(ROOT / '.rattle/rattle', ROOT / 'build/downloads/bazel')
    with tempfile.TemporaryDirectory(dir=ROOT / 'build') as temp:
        run(Path(temp), args.name, args.fixtures)
