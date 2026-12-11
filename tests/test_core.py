import os
import tempfile
import unittest
from pathlib import Path

from koral.modules.forensic import hash_path, create_baseline, verify_baseline
from koral.modules import intel
from koral.core.db import add_event, recent_events
from koral.core.analyzer import analyze_events

class KoralTests(unittest.TestCase):
    def test_hash_and_baseline(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); f = root / "sample.txt"; f.write_text("hello")
            self.assertEqual(len(hash_path(f)["sha256"]), 64)
            manifest = root / "baseline.json"
            create_baseline(root, manifest)
            result = verify_baseline(root, manifest)
            self.assertTrue(any(x["path"] == "sample.txt" and x["status"] == "unchanged" for x in result))

    def test_event_severity_and_analyzer(self):
        add_event("test_event", "high", "unit-test", "test event")
        self.assertGreaterEqual(analyze_events()["risk_score"], 0)
        self.assertIsInstance(recent_events(5), list)

if __name__ == "__main__":
    unittest.main()
