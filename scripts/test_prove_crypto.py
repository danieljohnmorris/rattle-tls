"""Evidence that must not count as a successful production proof."""

from contextlib import redirect_stdout
import io
import os
from pathlib import Path
import signal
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

    def test_bit_length_needs_a_refusal_not_split_exhaustion(self):
        report = (
            f"ERROR: Checking the theorem of {proof.TARGET} failed: (Exit 1): rattle failed\n"
            "error: list the hypothesis — under `only` the hypotheses are just those that the goal binds\n"
            "   --> crates/crypto/proofs/Lib.antt:1:84\n"
            "      `grind` found no proof. The goal asks for `k.wrapping_mul-bits.result ≡ 8 * n % 2 ^ 64`\n"
            "found 1 error\nERROR: Build did NOT complete successfully\n"
        )
        self.assertTrue(proof.rejected(1, report, 'sha256-length-bits', ['sha256-returns']))
        limited = report.replace('found no proof.', 'stopped at its own limit of splits in one case')
        self.assertFalse(proof.rejected(1, limited, 'sha256-length-bits', ['sha256-returns']))

    def test_controls_are_independent_and_recovery_is_required(self):
        source = (proof.CRATE / 'src/sha256.rt').read_text()
        expected = [source, *(source.replace(old, new) for _, _, old, new in proof.MUTATIONS), source]
        declarations = proof.proof_declarations((proof.CRATE / 'proofs/Lib.antt').read_text())

        for failure in (None, 'accepted', 'unrelated', 'restore'):
            observed = []

            def build(work, bazel, timeout):
                index = len(observed)
                observed.append((work / 'crates/crypto/src/sha256.rt').read_text())
                if index == 0 or index == 12:
                    return (1 if index and failure == 'restore' else 0), ''
                if failure == 'accepted':
                    return 0, ''
                if failure == 'unrelated':
                    return 1, 'missing compiler'
                name = proof.MUTATIONS[index - 1][0]
                row = declarations.index(proof.OBLIGATIONS[name]) + 1
                return 1, (
                    f"ERROR: Checking the theorem of {proof.TARGET} failed: (Exit 1): rattle failed\n"
                    "error: `grind` found no proof.\n"
                    f" --> crates/crypto/proofs/Lib.antt:{row}:1\nfound 1 error\n"
                    "ERROR: Build did NOT complete successfully\n"
                )

            with (self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmp,
                  patch.object(proof, 'build', build), patch.object(proof, 'require_proof'),
                  redirect_stdout(io.StringIO())):
                root = Path(tmp)
                if failure:
                    with self.assertRaisesRegex(SystemExit, 'restored' if failure == 'restore' else 'round-constant'):
                        proof.verify(root / 'work', root, root / 'bazel', True)
                else:
                    proof.verify(root / 'work', root, root / 'bazel', True)
                    self.assertEqual(observed, expected)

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
                rev.side_effect = ['abc', 'other/rattle\n']
                with self.assertRaisesRegex(SystemExit, 'directory'):
                    proof.check_pin(rattle, Path('/bin/sh'))
                rev.side_effect = ['abc', 'rattle/\n', 'rattle/input.bzl\n']
                with patch('subprocess.run'), self.assertRaisesRegex(SystemExit, 'input.bzl'):
                    proof.check_pin(rattle, Path('/bin/sh'))
                bazel = Path('/bin/sh')
                (root / 'toolchain/pin.env').write_text(
                    f'RATTLE_REV=abc\nBAZEL_SHA={proof.digest(bazel)}\nRATTLE_BINARY_SHA=bad\n')
                (rattle / 'build').mkdir()
                compiler = rattle / 'build/rattle'
                compiler.write_bytes(b'wrong compiler')
                compiler.chmod(0o700)
                rev.side_effect = ['abc', 'rattle/\n', '']
                with patch('subprocess.run'), self.assertRaisesRegex(SystemExit, 'build/rattle'):
                    proof.check_pin(rattle, bazel)

    def test_timeout_reaps_process(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            child = root / 'block'
            child.write_text('#!/bin/sh\necho $$ > pid\necho last-action\nexec sleep 60\n')
            child.chmod(0o700)
            output = io.StringIO()
            with redirect_stdout(output), self.assertRaises(subprocess.TimeoutExpired):
                proof.build(root, child, 1)
            self.assertIn('last-action', output.getvalue())
            with self.assertRaises(ProcessLookupError):
                os.kill(int((root / 'pid').read_text()), 0)

    def test_hangup_unwinds_workspace(self):
        def interrupt(work, *_):
            self.assertTrue(work.parent.is_dir())
            handler = signal.getsignal(signal.SIGHUP)
            self.assertTrue(callable(handler))
            handler(signal.SIGHUP, None)

        for sig in (signal.SIGHUP, signal.SIGTERM):
            self.addCleanup(signal.signal, sig, signal.getsignal(sig))
        with (patch.object(proof, 'check_pin'), patch('sys.argv', ['prove_crypto']),
              patch.object(proof, 'verify', side_effect=interrupt) as verify,
              self.assertRaises(SystemExit) as exc):
            proof.main()
        self.assertEqual(exc.exception.code, 128 + signal.SIGHUP)
        self.assertFalse(verify.call_args.args[0].parent.exists())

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
