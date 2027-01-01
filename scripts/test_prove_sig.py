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
            self.REPORT + "error: missing dependency\n",
        ):
            self.assertFalse(self.refused(1, output), output)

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
