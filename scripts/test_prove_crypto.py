"""Evidence that must not count as a successful production proof."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import prove_crypto as proof
from site_kit import parse_crate_apis


class ProofTests(unittest.TestCase):
    def test_contract_in_api(self):
        crate, = parse_crate_apis(proof.ROOT, [('crypto', 'rattle_tls_crypto')])
        item, = [i for i in crate['items'] if i['name'] == 'sha256' and i['kind'] == 'fn']
        self.assertEqual(item['signature'], 'pub fn sha256(data: &[u8]) -> [u8; 32]')
        self.assertEqual(item['contracts'], ['ensures { result ≡ specs.sha256 data.now }'])
        self.assertIn('#[total]', item['attrs'])

    def test_only_relevant_theorem_failures_count(self):
        report = (
            f"ERROR: Checking the theorem of {proof.TARGET} failed: (Exit 1): rattle failed\n"
            "error: computed as far as they go, the two types are `1` (expected) and `2` (found)\n"
            "   --> crates/crypto/proofs/Lib.antt:2:9\nfound 1 error\n"
            "ERROR: Build did NOT complete successfully\n"
        )
        declarations = proof.proof_declarations("pub sha256-sha256-loop-off-init : T\nbody")

        def refused(status, diagnostic):
            return proof.rejected(status, diagnostic, 'sha256-initial-hash', declarations)

        self.assertTrue(refused(1, report))
        for status in (0, -9, 3, 124, 137):
            self.assertFalse(refused(status, report))
        for diagnostic in (
            f"Checking the theorem of {proof.TARGET}\nKilled",
            report.replace(proof.TARGET, '//unrelated'),
            report.replace('Lib.antt:2', 'Lib.antt:3'),
            report.replace('computed as far as they go', 'syntax error'),
            report + 'error: missing dependency',
            report + 'ERROR: process killed',
            report.replace('found 1 error', ''),
        ):
            self.assertFalse(refused(1, diagnostic))
        self.assertFalse(proof.rejected(1, report, 'sha256-ch-not', declarations))

    def test_missing_or_ambiguous_control(self):
        mutation = proof.MUTATIONS[0]
        for source in ['', mutation[2] * 2]:
            with self.assertRaisesRegex(SystemExit, mutation[0]):
                proof.mutate(source, mutation)

    def test_missing_and_empty_proof_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            package = work / 'bazel-bin/crates/crypto'
            package.mkdir(parents=True)
            (package / 'rattle_tls_crypto.rti').touch()
            for step in ('theorem', 'typing'):
                path = package / f'rattle_tls_crypto.{step}'
                with self.assertRaisesRegex(SystemExit, step):
                    proof.require_proof(work)
                path.touch()
                with self.assertRaisesRegex(SystemExit, step):
                    proof.require_proof(work)
                path.write_bytes(b'nonempty')

    def test_pin_and_compiler_are_mandatory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rattle = root / 'rattle'
            rattle.mkdir()
            (root / 'toolchain').mkdir()
            (root / 'toolchain/pin.env').write_text('RATTLE_REV=abc\nBAZEL_SHA=bad\nRATTLE_BINARY_SHA=bad\n')
            with patch.object(proof, 'ROOT', root), patch('subprocess.check_output') as rev:
                rev.side_effect = subprocess.CalledProcessError(128, 'git')
                with self.assertRaises(subprocess.CalledProcessError):
                    proof.check_pin(rattle, Path('/bin/sh'))
                rev.side_effect = None
                rev.return_value = 'wrong'
                with self.assertRaisesRegex(SystemExit, 'Expected Rattle'):
                    proof.check_pin(rattle, Path('/bin/sh'))
                rev.return_value = 'abc'
                with patch('subprocess.run'), self.assertRaisesRegex(SystemExit, 'SHA-256'):
                    proof.check_pin(rattle, Path('/bin/sh'))

    def test_timeout_reaps_process(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            child = root / 'block'
            child.write_text('#!/bin/sh\necho $$ > pid\nexec sleep 60\n')
            child.chmod(0o700)
            with self.assertRaises(subprocess.TimeoutExpired):
                proof.build(root, child, 1)
            with self.assertRaises(ProcessLookupError):
                os.kill(int((root / 'pid').read_text()), 0)

    def test_does_not_stage_in_compiler_or_modify_original(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sentinel = root / 'rattle_tls_crypto_check/keep'
            sentinel.parent.mkdir()
            sentinel.write_text('user file')
            work = root / 'work'
            original = (proof.CRATE / 'src/sha256.rt').read_bytes()
            with patch.object(proof, 'build', return_value=(1, 'missing prerequisite')):
                with self.assertRaisesRegex(SystemExit, 'baseline'):
                    proof.verify(work, root, root / 'bazel', True)
            self.assertEqual(sentinel.read_text(), 'user file')
            self.assertEqual((work / 'crates/crypto/src/sha256.rt').read_bytes(), original)
            self.assertEqual((proof.CRATE / 'src/sha256.rt').read_bytes(), original)


if __name__ == '__main__':
    unittest.main()
