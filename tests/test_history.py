"""Tests for the JSON history (metadata only, never plaintext)."""

import json
import tempfile
import unittest
from pathlib import Path

import analysis
import history


class HistoryTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.path = Path(self._tmp.name) / "data" / "history.json"
        self.report = analysis.analyze("Kx9!pQ2#mZ7@wL4$")

    def tearDown(self):
        self._tmp.cleanup()

    def test_missing_file_is_empty(self):
        self.assertEqual(history.load_history(self.path), [])

    def test_add_and_load_roundtrip(self):
        history.add_entry(self.report, self.path)
        entries = history.load_history(self.path)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["score"], self.report.score)
        self.assertEqual(entries[0]["label"], self.report.label)

    def test_plaintext_password_is_never_stored(self):
        password = "Kx9!pQ2#mZ7@wL4$"
        history.add_entry(self.report, self.path)
        raw = self.path.read_text(encoding="utf-8")
        self.assertNotIn(password, raw)

    def test_corrupt_file_is_treated_as_empty(self):
        self.path.parent.mkdir(parents=True)
        self.path.write_text("{not json", encoding="utf-8")
        self.assertEqual(history.load_history(self.path), [])

    def test_history_is_capped(self):
        for _ in range(history.MAX_ENTRIES + 5):
            history.add_entry(self.report, self.path)
        self.assertEqual(
            len(history.load_history(self.path)), history.MAX_ENTRIES
        )

    def test_clear_history(self):
        history.add_entry(self.report, self.path)
        history.clear_history(self.path)
        self.assertEqual(history.load_history(self.path), [])

    def test_written_json_is_valid(self):
        history.add_entry(self.report, self.path)
        json.loads(self.path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
