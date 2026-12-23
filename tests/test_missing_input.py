"""Missing input must give a clear error, not a traceback or an empty result."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


MAIN = Path(__file__).resolve().parents[1] / "main.py"


class MissingInputTests(unittest.TestCase):
    def assert_clear_error(self, *args: str, expected: str) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run([sys.executable, str(MAIN), *args], cwd=tmp, capture_output=True, text=True)
            self.assertEqual(2, result.returncode, result.stdout + result.stderr)
            self.assertIn(expected, result.stderr)
            self.assertNotIn("Traceback", result.stderr)
            self.assertEqual([], list(Path(tmp).iterdir()))

    def test_missing_log(self) -> None:
        self.assert_clear_error("missing.log", expected="input file not found: missing.log")


if __name__ == "__main__":
    unittest.main()
