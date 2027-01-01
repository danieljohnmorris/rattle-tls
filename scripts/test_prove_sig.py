#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Evidence that must not count as a refusal of the P-384 proof."""

import unittest

import prove_sig as proof
from prove_crypto import mutate


class RefusalTests(unittest.TestCase):
    OBLIGATION = "ecdsa-jac_double-returns"
    OWNERS = {"Points.antt": ["", OBLIGATION, "ecdsa-jac_add-returns"]}
    REPORT = (
        f"ERROR: Checking the theorem of {proof.TARGET} failed: (Exit 1): rattle failed\n"
        "error: computed as far as they go, the two types differ\n"
        "   --> crates/sig/proofs/Points.antt:2:9\nfound 1 error\n"
        "ERROR: Build did NOT complete successfully\n"
    )

    def refused(self, status, output):
        return proof.rejected(status, output, self.OBLIGATION, self.OWNERS)

    def test_only_the_named_obligation_counts(self):
        self.assertTrue(self.refused(1, self.REPORT))
        for status in (0, -9, 3, 137):
            self.assertFalse(self.refused(status, self.REPORT))
        for output in (
            "Killed",
            self.REPORT.replace(proof.TARGET, "//unrelated"),
            self.REPORT.replace("antt:2:", "antt:3:"),
            self.REPORT.replace("antt:2:", "antt:9:"),
            self.REPORT.replace("found 1 error", ""),
            self.REPORT.replace("computed as far as they go", "record `k` has no field `m`"),
            self.REPORT.replace("computed as far as they go", "`grind` stopped at its own limit"),
            self.REPORT.replace("computed as far as they go, the two types differ", "syntax error: unexpected token"),
            self.REPORT.replace("computed as far as they go, the two types differ", "expected 2 arguments, found 3"),
            self.REPORT + "error: missing dependency\n",
        ):
            self.assertFalse(self.refused(1, output), output)

        # Known AnTT proof-failure diagnostics at the named obligation must count as refusals.
        for diag in (
            "`grind` found no proof.",
            "`grind_qf` finds no proof, but the goal may hold",
            "expected type `a ≡ b`\n   --> crates/sig/proofs/Points.antt:2:9\n      but this has type `a ≡ c`",
            "as printed, the two types differ only where one has `1` (expected) and the other has `0` (found)",
            "computed as far as they go, the two indices are `1` (the constructor's) and `0` (the expected type's)",
            "list the hypothesis — under `only` the hypotheses are bound\n   --> crates/sig/proofs/Points.antt:2:9\n      `grind` found no proof.",
            "`same_if_list_eq` was not used so far: take `only` out\n   --> crates/sig/proofs/Points.antt:2:9\n      under `only` the hypotheses are just those that the goal binds: `grind` found no proof.",
            "`rw`: no occurrence of the path's left endpoint in the goal.",
            "tactic failed\n   --> crates/sig/proofs/Points.antt:2:9\n      `cc`: the equations do not join",
        ):
            if "\n" in diag:
                rep = (
                    f"ERROR: Checking the theorem of {proof.TARGET} failed: (Exit 1): rattle failed\n"
                    f"error: {diag}\nfound 1 error\n"
                    "ERROR: Build did NOT complete successfully\n"
                )
            else:
                rep = self.REPORT.replace("computed as far as they go, the two types differ", diag)
            self.assertTrue(self.refused(1, rep), rep)

    def test_each_mutation_has_one_site_and_a_proof(self):
        crate = proof.ROOT / "crates/sig"
        owners = {name for lines in proof.declarations(crate).values() for name in lines}
        self.assertEqual(len({m[0] for m in proof.MUTATIONS}), 17)
        self.assertEqual(len({m[1:4] for m in proof.MUTATIONS}), 17)
        for name, rel, old, new, obligation in proof.MUTATIONS:
            source = (crate / "src" / rel).read_text()
            self.assertNotEqual(mutate(source, (name, rel, old, new)), source)
            self.assertIn(obligation, owners)


if __name__ == "__main__":
    unittest.main()
