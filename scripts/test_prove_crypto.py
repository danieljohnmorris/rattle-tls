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
        functions = {i['name'].split('::')[-1]: i for i in crate['items'] if i['kind'] == 'fn'}
        for name, result in [('x25519_public_key', 'public_key secret.now'),
                             ('x25519_checked', 'checked scalar.now u_bytes.now'),
                             ('ct_is_zero_32', 'is_zero x.now')]:
            self.assertEqual(functions[name]['contracts'], [f'ensures {{ result ≡ specs.curve.{result} }}'])
            self.assertNotIn('ensures', functions[name]['signature'])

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
        files = {m[1] for m in proof.MUTATIONS}
        source = {rel: (proof.CRATE / rel).read_text() for rel in files}
        expected = [source, *({**source, rel: source[rel].replace(old, new)}
                              for _, rel, old, new in proof.MUTATIONS), source]

        for failure in (None, 'accepted', 'unrelated', 'restore'):
            observed = []

            def build(work, bazel, timeout):
                index = len(observed)
                observed.append({rel: (work / 'crates/crypto' / rel).read_text() for rel in files})
                if index == 0 or index == len(expected) - 1:
                    return (1 if index and failure == 'restore' else 0), ''
                if failure == 'accepted':
                    return 0, ''
                if failure == 'unrelated':
                    return 1, 'missing compiler'
                name = proof.MUTATIONS[index - 1][0]
                return 1, self.refusal(name)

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

    def refusal(self, name):
        module = 'Curve' if name.startswith('x25519-') else 'Lib'
        declarations = proof.proof_declarations((proof.CRATE / f'proofs/{module}.antt').read_text())
        row = declarations.index(proof.OBLIGATIONS[name]) + 1
        diagnostic = '`grind` found no proof.'
        details = ''
        if name == 'x25519-base':
            diagnostic = 'computed as far as they go, the two types differ: `9` (expected) and `8` (found)'
        elif name in {'x25519-scan', 'x25519-ladder'}:
            diagnostic = 'list the missing equation'
            target = 'aggregate k.args.x.now' if name == 'x25519-scan' else 'ladder (set'
            details = f'`cc`: the equations do not join `actual` to `{target} …`\n'
        elif name in {'x25519-reject', 'x25519-value'}:
            diagnostic = '`grind_qf` finds no proof, but the goal may hold'
            details = 'checked k.args.scalar.now k.args.u_bytes.now\n'
            if name == 'x25519-reject':
                details += 'k.if-not-ct_is_zero_32.value = none\n'
            else:
                details += 'k.args.scalar.now ≡ x25519 k.args.scalar.now k.args.u_bytes.now\n'
        return (
            f"ERROR: Checking the theorem of {proof.TARGET} failed: (Exit 1): rattle failed\n"
            f"error: {diagnostic}\n --> crates/crypto/proofs/{module}.antt:{row}:1\n"
            f"{details}found 1 error\nERROR: Build did NOT complete successfully\n"
        )

    def test_curve_controls_require_matching_proof_and_goal(self):
        declarations = proof.proof_declarations((proof.CRATE / 'proofs/Curve.antt').read_text())
        for name in ('x25519-base', 'x25519-scan', 'x25519-ladder', 'x25519-reject', 'x25519-value'):
            report = self.refusal(name)
            self.assertTrue(proof.rejected(1, report, name, declarations))
            for other in (report.replace('Curve.antt', 'Lib.antt'),
                          report.replace('`9`', '`10`').replace('to `', 'to `other-').replace('checked ', 'other '),
                          report + '\nerror: syntax error\n'):
                self.assertFalse(proof.rejected(1, other, name, declarations))

        self.assertFalse(proof.rejected(1, self.refusal('x25519-reject'), 'x25519-value', declarations))
        self.assertFalse(proof.rejected(1, self.refusal('x25519-value'), 'x25519-reject', declarations))

    def test_duplicate_checked_exchange_mutation_is_not_independent(self):
        reject = next(m for m in proof.MUTATIONS if m[0] == 'x25519-reject')
        cases = [(m[0], *reject[1:]) if m[0] == 'x25519-value' else m for m in proof.MUTATIONS]
        with (tempfile.TemporaryDirectory() as tmp, patch.object(proof, 'MUTATIONS', cases),
              patch.object(proof, 'build', return_value=(0, '')), patch.object(proof, 'require_proof'),
              self.assertRaisesRegex(SystemExit, 'Incomplete')):
            root = Path(tmp)
            proof.verify(root / 'work', root, root / 'bazel', True)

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
