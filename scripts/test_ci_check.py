"""Guard against a green native build with missing or unresolvable seed inputs."""

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import ci_check


class SeedInputs(unittest.TestCase):
    def test_incomplete_or_divergent_seed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shutil.copyfile(ci_check.ROOT / 'Seed.toml', root / 'Seed.toml')
            shutil.copytree(ci_check.ROOT / 'crates', root / 'crates',
                            ignore=shutil.ignore_patterns('target', 'bazel-*', '.maraca'))
            with patch.object(ci_check, 'ROOT', root):
                ci_check.check_inputs()
                for file, old, new, reason in [
                    ('crates/mlkem/Seed.toml', '"^0.5.0"', '"^0.5.1"', 'unexpected dependencies'),
                    ('crates/mlkem/Seed.toml', '"^0.5.0"', '{ path = "../crypto" }', 'unexpected dependencies'),
                    ('crates/mlkem/Seed.toml', 'rattle_tls_crypto = "^0.5.0"', '', 'unexpected dependencies'),
                    ('crates/crypto/Seed.toml', '[dependencies]', '[dependencies]\nother = "*"', 'unexpected dependencies'),
                    ('crates/crypto/Seed.toml', '"rattle_tls_crypto"', '"other"', 'wrong seed identity'),
                    ('Seed.toml', '"^0.8.0"', '"*"', 'root seed disagrees'),
                    ('crates/core/src/lib.rt', None, '', 'missing or empty input'),
                    ('crates/crypto/proofs/Lib.antt', None, '  ', 'missing or empty input'),
                ]:
                    with self.subTest(file=file, replacement=new):
                        path = root / file
                        before = path.read_text()
                        try:
                            path.write_text(new if old is None else before.replace(old, new))
                            with self.assertRaisesRegex(SystemExit, reason):
                                ci_check.check_inputs()
                        finally:
                            path.write_text(before)
                ci_check.check_inputs()

    def test_optimized_interpreter_is_not_a_pass(self):
        result = subprocess.run([sys.executable, '-O', ci_check.__file__], capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn('requires Python assertions', result.stderr)
        self.assertNotIn('PASS', result.stdout)


if __name__ == '__main__':
    unittest.main()
