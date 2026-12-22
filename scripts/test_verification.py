"""Failure cases that must not count as proof evidence."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from check_antt_specs import rejected_alert
from prove import mutations, rejected_goal
from test_seed import compatible, stage_seed
from verify_linux import libraries, require_proof


class VerificationTests(unittest.TestCase):
    def test_crypto_caret_allows_a_patch_without_raising_the_floor(self):
        self.assertTrue(compatible('^0.5.0', '0.5.1'))
        self.assertFalse(compatible('^0.5.2', '0.5.1'))
        self.assertFalse(compatible('^0.4.0', '0.5.1'))
        self.assertFalse(compatible('^0.0.1', '0.0.2'))
        self.assertFalse(compatible('^0.5.bad', '0.5.1'))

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

    def test_focused_build_excludes_unrelated_crates(self):
        self.assertEqual(libraries('crypto'), ['crypto'])
        self.assertCountEqual(libraries('sig'), ['crypto', 'sig'])
        self.assertCountEqual(libraries('x509'), ['core', 'crypto', 'sig', 'x509'])

    def test_inconclusive_spec_check(self):
        report = 'fatal_alert_closes_app_data\nLib.antt: 36 declaration(s) admitted, 1 rejected, 0 with holes'
        self.assertFalse(rejected_alert(3, report))
        self.assertFalse(rejected_alert(1, report.replace('fatal_alert_closes_app_data', 'other')))

    def test_only_the_intended_goal_can_fail(self):
        error = "error: `step` has goals that its tactic doesn't prove"
        self.assertFalse(rejected_goal(error, 'other'))
        self.assertFalse(rejected_goal(error + '\n  error: missing dependency', 'step'))
        self.assertFalse(rejected_goal('error: expected expression', 'step'))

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
            with self.assertRaisesRegex(SystemExit, 'typing'):
                require_proof(package, 'lib')


if __name__ == '__main__':
    unittest.main()
