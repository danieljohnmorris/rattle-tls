"""Failure cases that must not count as proof evidence."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from check_antt_specs import find_antt, rejected_alert
from prove import SUITES, check_inventory, main as prove_main, mutations, rejected_goal, run_prove
from site_kit import parse_crate_apis
from test_seed import check_profiles, check_provider, compatible, stage_certificates, stage_seed
from verify_linux import libraries, require_proof


class VerificationTests(unittest.TestCase):
    def test_crypto_caret_allows_a_patch_without_raising_the_floor(self):
        self.assertTrue(compatible('^0.5.0', '0.5.1'))
        self.assertFalse(compatible('^0.5.2', '0.5.1'))
        self.assertFalse(compatible('^0.4.0', '0.5.1'))
        self.assertFalse(compatible('^0.0.1', '0.0.2'))
        self.assertFalse(compatible('^0.5.bad', '0.5.1'))

    def test_standalone_mlkem_requires_crypto(self):
        with tempfile.TemporaryDirectory() as tmp, patch('test_seed.ROOT', Path(tmp)):
            seed = Path(tmp) / 'crates/mlkem'
            seed.mkdir(parents=True)
            (seed / 'Seed.toml').write_text(
                '[seed]\nname = "rattle_tls_mlkem"\nkind = "lib"\nversion = "0.5.0"\n[dependencies]\n'
            )
            with self.assertRaisesRegex(ValueError, 'dependencies'):
                stage_seed(Path(tmp), 'mlkem', '0.5.0')

    def test_crypto_rejects_non_table_dependencies(self):
        with tempfile.TemporaryDirectory() as tmp, patch('test_seed.ROOT', Path(tmp)):
            crypto = Path(tmp) / 'crates/crypto'
            crypto.mkdir(parents=True)
            for invalid in ('[]', '""'):
                with self.subTest(dependencies=invalid):
                    (crypto / 'Seed.toml').write_text(
                        f'dependencies = {invalid}\n[seed]\nname = "rattle_tls_crypto"\n'
                        'kind = "lib"\nversion = "0.5.0"\n'
                    )
                    with tempfile.TemporaryDirectory() as work:
                        with self.assertRaisesRegex(ValueError, 'dependencies'):
                            stage_seed(Path(work), 'crypto', '0.5.0')

    def test_x509_requires_the_complete_compatible_dependency_set(self):
        with tempfile.TemporaryDirectory() as tmp, patch('test_seed.ROOT', Path(tmp)):
            seed = Path(tmp) / 'crates/x509'
            seed.mkdir(parents=True)
            base = ('[seed]\nname = "rattle_tls_x509"\nkind = "lib"\nversion = "0.5.1"\n'
                    '[dependencies]\nrattle_tls_crypto = "^0.5.0"\nrattle_tls_core = "^0.5.0"\n')
            sig = 'rattle_tls_sig = "^0.5.0"\n'
            for extra in ('', 'rattle_tls_sig = "^0.6.0"', sig + 'rattle_tls = "^0.5.0"'):
                with self.subTest(extra=extra):
                    (seed / 'Seed.toml').write_text(base + extra)
                    with self.assertRaisesRegex(ValueError, 'dependencies'):
                        stage_seed(Path(tmp), 'x509', '0.5.1')
            (seed / 'Seed.toml').write_text(base + sig)
            stage_seed(Path(tmp), 'x509', '0.5.1')
            self.assertIn('bazel_dep(name = "rattle_tls_sig")', (Path(tmp) / 'x509/MODULE.bazel').read_text())

    def test_x509_inventory_rejects_missing_truncated_and_repeated_certificates(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stage_certificates(root)
            certs = Path(__file__).resolve().parents[1] / 'tests/fixtures/x509'
            staged = root / 'tests/fixtures/x509'
            (staged / 'SHA256SUMS').write_bytes((certs / 'SHA256SUMS').read_bytes())
            leaf = staged / 'profiles/p384-leaf.pem'
            issuer = staged / 'profiles/p384-intermediate.pem'
            issuer.unlink()
            with patch('test_seed.ROOT', root):
                for invalid in (None, leaf.read_bytes()[:128], leaf.read_bytes()):
                    if invalid is not None:
                        issuer.write_bytes(invalid)
                    with self.assertRaisesRegex(ValueError, 'inventory'):
                        stage_certificates(root / 'copy')

    def test_profile_coverage_rejects_omissions_even_with_unchanged_totals(self):
        root = Path(__file__).resolve().parents[1]
        names = sorted(p.stem for p in (root / 'tests/fixtures/x509/profiles').glob('*.pem'))
        for incomplete in (names[1:], names[1:] + [names[-1]]):
            with self.assertRaisesRegex(ValueError, 'profiles'):
                check_profiles(root, ''.join(f'Checked profile: {n}\n' for n in incomplete))

    def test_provider_requires_paired_crypto_and_all_four_sites(self):
        calls = [dict(file='src/kem.rt', line=line, fn_name=fn, functionally_verified=True)
                 for line, fn in enumerate(['x25519_public_key', 'x25519_checked'] * 2, 1)]
        crypto = Path('crypto')
        dep = dict(name='rattle_tls_crypto', source_dir=str(crypto), called_fns=calls)
        audit = dict(seed_name='rattle_tls_mlkem', policy_level='used_functional', passed=True,
                     violations=[], dependencies=[dep])
        check_provider(audit, crypto)
        for bad in ([], calls[:-1], calls[:-1] + [calls[1]],
                    calls[:-1] + [dict(calls[-1], functionally_verified=False)],
                    calls[:-1] + [dict(calls[-1], fn_name='x25519_public_key')]):
            with self.assertRaisesRegex(ValueError, 'four verified'):
                check_provider(dict(audit, dependencies=[dict(dep, called_fns=bad)]), crypto)
        for bad in (dict(audit, passed=False), dict(audit, violations=['missing contract']),
                    dict(audit, policy_level='other'), dict(audit, dependencies=[dict(dep, source_dir='registry')])):
            with self.assertRaises(ValueError):
                check_provider(bad, crypto)

    def test_multiline_contract_opener_is_not_a_function_body(self):
        root = Path(__file__).resolve().parents[1]
        [api] = parse_crate_apis(root, [('core', 'rattle_tls_core')])
        item, = [i for i in api['items'] if i['name'] == 'mtls_server_can_connect']
        self.assertIn('requires flags_bool {', item['contracts'])

    def test_api_paths_distinguish_module_helpers_from_reexports(self):
        root = Path(__file__).resolve().parents[1]
        [api] = parse_crate_apis(root, [('x509', 'rattle_tls_x509')])
        names = {item['name'] for item in api['items']}
        self.assertIn('der::tlv_bytes', names)
        self.assertIn('der::tlv_raw', names)
        self.assertIn('read_tlv', names)
        self.assertIn('RootCertStore::verify_chain', names)

    def test_focused_build_excludes_unrelated_crates(self):
        self.assertEqual(libraries('crypto'), ['crypto'])
        self.assertCountEqual(libraries('sig'), ['crypto', 'sig'])
        self.assertCountEqual(libraries('x509'), ['core', 'crypto', 'sig', 'x509'])

    def test_antt_build_outside_compiler_checkout(self):
        with tempfile.TemporaryDirectory() as tmp, patch('check_antt_specs.ROOT', Path(tmp)), \
                patch.dict(os.environ, {}, clear=True):
            built = Path(tmp) / 'build/antt/release/antt'
            built.parent.mkdir(parents=True)
            built.touch()
            self.assertEqual(find_antt(), built)
            os.environ['ANTT'] = str(Path(tmp) / 'missing')
            with self.assertRaisesRegex(SystemExit, 'missing'):
                find_antt()

    def test_inconclusive_spec_check(self):
        report = 'fatal_alert_closes_app_data\nLib.antt: 36 declaration(s) admitted, 1 rejected, 0 with holes'
        self.assertFalse(rejected_alert(3, report))
        self.assertFalse(rejected_alert(1, report.replace('fatal_alert_closes_app_data', 'other')))

    def test_only_the_intended_goal_can_fail(self):
        error = "error: `step` has goals that its tactic doesn't prove"
        self.assertFalse(rejected_goal(error, 'other'))
        self.assertFalse(rejected_goal(error + '\n  error: missing dependency', 'step'))
        self.assertFalse(rejected_goal('error: expected expression', 'step'))

    def test_positive_all_requires_every_suite(self):
        with patch('sys.argv', ['prove.py', '--suite', 'all']), patch.dict(SUITES, clear=True):
            with self.assertRaisesRegex(SystemExit, 'suite inventory'):
                prove_main()
        check_inventory()

    def test_positive_proof_requires_fresh_output(self):
        with tempfile.TemporaryDirectory() as tmp, patch('prove.ROOT', Path(tmp)):
            root = Path(tmp)
            script = root / 'rattle/bootstrap/macos/prove_macos.py'
            script.parent.mkdir(parents=True)
            binary = root / 'kernel'
            for code in ('', 'import sys; open(sys.argv[-1], "wb").close()'):
                script.write_text(code)
                binary.write_bytes(b'stale')
                with self.assertRaisesRegex(SystemExit, 'Missing or empty proof binary'):
                    run_prove(root / 'model.rt', root / 'proof.antt', binary, 'model', 'arm64-macos', root, 1)

    def test_same_count_cannot_replace_client_closure_control(self):
        cfg = SUITES['core']
        substitute = ('skip-after-client-hello', 'client_fsm_step',
                      'if state == C_START && event == EV_SEND_CH { C_WAIT_SH }',
                      'if state == C_START && event == EV_SEND_CH { C_CONNECTED }')
        controls = [substitute if m[0] == 'unexpected-client-event-kept-open' else m for m in cfg['mutations']]
        with patch.dict(cfg, mutations=controls):
            with self.assertRaisesRegex(SystemExit, 'controls for core'):
                check_inventory()
        check_inventory()

    def test_kernel_inventory_requires_distinct_refusals(self):
        controls = SUITES['core']['mutations']
        first = controls[0]
        for bad in ([], controls[:-1], controls[:-1] + [first],
                    controls[:-1] + [('different-name', *first[1:])],
                    controls[:-1] + [(*first[:3], first[2])]):
            with patch.dict(SUITES['core'], mutations=bad):
                with self.assertRaisesRegex(SystemExit, 'controls for core'):
                    check_inventory()
        check_inventory()
        for cfg in SUITES.values():
            variants = list(mutations(cfg))
            self.assertEqual(len({source for _, source, _ in variants}), len(cfg['mutations']))

    def test_duplicate_in_another_function(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / 'kernel.rt'
            first = 'pub fn other() -> u8 {\n    1\n}\n'
            source.write_text(first + first.replace('other', 'intended'))
            cfg = {'source': source, 'mutations': [('control', 'intended', '    1', '    0')]}
            _, changed, _ = next(mutations(cfg))
            self.assertEqual(changed, first + 'pub fn intended() -> u8 {\n    0\n}\n')
            source.write_text(first)
            with self.assertRaisesRegex(SystemExit, 'intended'):
                next(mutations(cfg))

    def test_code_only_build_and_missing_typing(self):
        with tempfile.TemporaryDirectory() as tmp:
            package = Path(tmp)
            (package / 'lib.interface').touch()
            with self.assertRaisesRegex(SystemExit, 'theorem'):
                require_proof(package, 'lib')
            (package / 'lib.theorem').touch()
            with self.assertRaisesRegex(SystemExit, 'theorem'):
                require_proof(package, 'lib')
            (package / 'lib.theorem').write_bytes(b'nonempty')
            (package / 'lib.typing').touch()
            with self.assertRaisesRegex(SystemExit, 'typing'):
                require_proof(package, 'lib')


if __name__ == '__main__':
    unittest.main()
