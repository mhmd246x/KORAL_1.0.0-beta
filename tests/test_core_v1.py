import tempfile
import unittest
from pathlib import Path

from koral.core.db import schema_version, add_event, recent_events
from koral.core.backup import create_backup, restore_backup
from koral.core.modules import module_health

class CoreV1Tests(unittest.TestCase):
    def test_schema_version_and_event_validation(self):
        self.assertEqual(schema_version(), 2)
        with self.assertRaises(ValueError):
            add_event("invalid", "unknown", "test", "bad severity")
        event_id = add_event("core_test", "info", "test", "migration is active")
        self.assertGreater(event_id, 0)
        self.assertTrue(any(e["event_type"] == "core_test" for e in recent_events(20)))

    def test_module_health_registry(self):
        result = module_health()
        self.assertGreaterEqual(result["module_count"], 5)
        self.assertEqual(result["healthy_count"], result["module_count"])

    def test_sqlite_backup_integrity(self):
        # Ensure the source database exists and contains the current schema.
        schema_version()
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "koral-backup.db"
            result = create_backup(target)
            self.assertEqual(result["integrity"], "ok")
            self.assertTrue(target.is_file())
            self.assertGreater(result["size_bytes"], 0)
            add_event("after_backup", "low", "test", "this event should be rolled back by restore")
            restored = restore_backup(target)
            self.assertEqual(restored["integrity"], "ok")
            self.assertTrue(Path(restored["safety_backup"]).is_file())
            self.assertFalse(any(e["event_type"] == "after_backup" for e in recent_events(100)))

if __name__ == "__main__":
    unittest.main()
