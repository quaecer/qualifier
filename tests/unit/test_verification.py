# SPDX-License-Identifier: Apache-2.0
"""Check the dedicated verification CLI and the process exit-status convention."""

import json
import subprocess
import sys
import unittest

from quaecer.spec_qualification import suite_path


class VerificationTest(unittest.TestCase):
    def test_verify_dispatch_and_exit_status(self) -> None:
        cases = (
            ("receiver", "QUAL-TC-0050", "verified"),
            ("receiver", "QUAL-TC-0027", "mismatch"),
            ("receiver", "QUAL-TC-0034", "invalid"),
            ("wire", "QUAL-TC-0001", "invalid"),
        )
        for section, case, verdict in cases:
            with self.subTest(case=case):
                path = suite_path(section) / case / "input.json"
                command = [sys.executable, "-m", "quaecer.qualifier.cli"]
                completed = subprocess.run(
                    [*command, "verify", "--input", str(path)], capture_output=True, check=False
                )
                self.assertEqual(json.loads(completed.stdout), {"status": verdict})
                self.assertEqual(completed.returncode, int(verdict != "verified"))
                if section == "receiver":
                    response = subprocess.check_output(
                        [*command, "serve-process"], input=path.read_bytes()
                    )
                    self.assertEqual(json.loads(response), {"status": verdict})
