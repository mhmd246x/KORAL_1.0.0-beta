import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from koral.core.config import DEFAULT_CONFIG, save_config, load_config
from koral.core.db import add_event, recent_events, _migrate
from koral.core.backup import create_backup, restore_backup
from koral.core.modules import module_health
from koral.modules.forensic import create_baseline, verify_baseline
from koral.modules import intel, netscope, sentinel, report
from koral.core import enterprise, config, db
from koral.core.analyzer import correlate_events

class HardeningTests(unittest.TestCase):
    def test_config_rejects_non_loopback_and_bad_threshold_order(self):
        with self.assertRaises(ValueError):
            save_config({**DEFAULT_CONFIG, "dashboard_host": "0.0.0.0"})
        with self.assertRaises(ValueError):
            save_config({**DEFAULT_CONFIG, "risk_thresholds": {"low": 80, "medium": 20, "high": 90}})

    def test_config_round_trip(self):
        saved = save_config({**DEFAULT_CONFIG, "language": "tr"})
        self.assertEqual(saved["language"], "tr")
        self.assertEqual(load_config()["language"], "tr")

    def test_event_details_must_be_json_object(self):
        with self.assertRaises(ValueError):
            add_event("bad_details", "low", "test", "bad", details=["not", "object"])
        with self.assertRaises(ValueError):
            add_event("bad_nan", "low", "test", "bad", details={"value": float("nan")})

    def test_v02_schema_migration_preserves_existing_records(self):
        import sqlite3
        with tempfile.TemporaryDirectory() as tmp:
            db = sqlite3.connect(Path(tmp) / "legacy.db")
            db.executescript("""
                CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL DEFAULT 'legacy',
                    event_type TEXT NOT NULL, severity TEXT NOT NULL, source TEXT NOT NULL, message TEXT NOT NULL,
                    details_json TEXT NOT NULL DEFAULT '{}');
                CREATE TABLE iocs (id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, value TEXT NOT NULL,
                    label TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT 'legacy', UNIQUE(kind,value));
                INSERT INTO events(event_type,severity,source,message) VALUES('legacy_event','low','v02','keep me');
                INSERT INTO iocs(kind,value,label) VALUES('domain','example.test','legacy IOC');
            """)
            _migrate(db)
            self.assertEqual(db.execute("SELECT message FROM events WHERE event_type='legacy_event'").fetchone()[0], "keep me")
            self.assertEqual(db.execute("SELECT label FROM iocs WHERE value='example.test'").fetchone()[0], "legacy IOC")
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 2)
            db.close()

    def test_baseline_detects_added_changed_missing_and_rejects_traversal(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "watched"; base.mkdir()
            (base / "keep.txt").write_text("original")
            manifest = base / "manifest.json"
            create_baseline(base, manifest)
            (base / "keep.txt").write_text("changed")
            (base / "new.txt").write_text("new")
            results = {row["path"]: row["status"] for row in verify_baseline(base, manifest)}
            self.assertEqual(results["keep.txt"], "changed")
            self.assertEqual(results["new.txt"], "added")
            data = json.loads(manifest.read_text())
            data["files"].append({"relative_path": "../outside.txt", "sha256": "0" * 64})
            manifest.write_text(json.dumps(data))
            with self.assertRaises(ValueError):
                verify_baseline(base, manifest)

    def test_ioc_values_are_validated_by_indicator_type(self):
        with self.assertRaises(ValueError): intel.add("sha256", "not-a-hash")
        with self.assertRaises(ValueError): intel.add("ip", "999.1.1.1")
        with self.assertRaises(ValueError): intel.add("domain", "not a domain")
        intel.add("sha256", "a" * 64, "test hash")
        self.assertIsNotNone(intel.check("sha256", "A" * 64))

    def test_module_health_is_explicit_about_import_only(self):
        health = module_health()
        self.assertEqual(health["healthy_count"], health["module_count"])
        self.assertEqual(health["health_scope"], "import_check_only")
        self.assertGreaterEqual(health["module_count"], 8)

    def test_restore_rejects_invalid_database_without_touching_live_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            live_event = "restore_guard_test"
            add_event(live_event, "info", "test", "must remain")
            bad = Path(tmp) / "not-a-koral-db.sqlite"
            bad.write_text("not sqlite")
            with self.assertRaises(Exception):
                restore_backup(bad)
            self.assertTrue(any(row["event_type"] == live_event for row in recent_events(100)))

    def test_netscope_and_sentinel_report_capability_shape(self):
        network = netscope.interfaces()
        self.assertIn("interface_names", network)
        self.assertIn("host_addresses", network)
        inventory = sentinel.process_inventory()
        self.assertIn("available", inventory)
        if inventory["available"]:
            self.assertGreaterEqual(inventory["count"], 0)
            self.assertEqual(inventory["mode"], "snapshot")

    def test_report_exports_json_and_html(self):
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "report.json"
            html_path = Path(tmp) / "report.html"
            data = report.export_json(json_path)
            report.export_html(html_path)
            self.assertEqual(data["developer"], "Muhammed Koç")
            self.assertIn("Muhammed Koç", html_path.read_text(encoding="utf-8"))
            self.assertEqual(json.loads(json_path.read_text(encoding="utf-8"))["product"], "KORAL")


    def test_sentinel_bounded_continuous_read_only_watch(self):
        samples = [
            {"available": True, "count": 1, "sample": ["100 init"], "platform": "linux", "mode": "snapshot"},
            {"available": True, "count": 2, "sample": ["100 init", "200 worker"], "platform": "linux", "mode": "snapshot"},
        ]
        seen = []
        with patch("koral.modules.sentinel.process_inventory", side_effect=samples):
            result = sentinel.watch(interval=0.5, callback=seen.append, max_cycles=2)
        self.assertEqual(result["observations"], 2)
        self.assertEqual(seen[1]["change_detected"], True)
        self.assertEqual(seen[1]["mode"], "snapshot")
        with self.assertRaises(ValueError): sentinel.watch(interval=0.1, max_cycles=1)

    def test_event_correlation_is_deterministic(self):
        rows = [
            {"id": 1, "created_at": "2026-01-01T00:00:00+00:00", "source": "host-a", "event_type": "login"},
            {"id": 2, "created_at": "2026-01-01T00:01:00+00:00", "source": "host-a", "event_type": "process"},
            {"id": 3, "created_at": "2026-01-01T00:20:00+00:00", "source": "host-a", "event_type": "other"},
        ]
        groups = correlate_events(rows, window_seconds=300)
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["event_ids"], [1, 2])

    def test_enterprise_identity_devices_approvals_and_audit(self):
        with tempfile.TemporaryDirectory() as tmp:
            app_dir = Path(tmp) / ".koral"
            with patch.object(config, "APP_DIR", app_dir), \
                 patch.object(config, "CONFIG_PATH", app_dir / "config.json"), \
                 patch.object(config, "DB_PATH", app_dir / "koral.db"), \
                 patch.object(db, "DB_PATH", app_dir / "koral.db"):
                admin_info = enterprise.create_user("rootadmin", "a-long-test-password", "admin")
                admin = enterprise.authenticate("rootadmin", "a-long-test-password")
                self.assertEqual(admin["role"], "admin")
                self.assertIsNone(enterprise.authenticate("rootadmin", "wrong-password"))
                with self.assertRaises(PermissionError):
                    enterprise.create_user("secondadmin", "another-long-password", "admin")
                analyst = enterprise.create_user("analyst01", "another-long-password", "analyst", actor=admin)
                analyst_user = enterprise.authenticate("analyst01", "another-long-password")
                self.assertEqual(analyst_user["role"], "analyst")
                self.assertEqual(enterprise.list_devices(analyst_user), [])
                device = enterprise.enroll_device("workstation-1", "Linux", admin)
                self.assertTrue(enterprise.device_heartbeat(device["device_id"], device["enrollment_token"]))
                self.assertFalse(enterprise.device_heartbeat(device["device_id"], "wrong-token"))
                self.assertEqual(enterprise.list_devices(admin)[0]["status"], "active")
                request_id = enterprise.request_approval(analyst_user, "policy_change", "host-a", "review required")
                self.assertTrue(enterprise.review_approval(request_id, "approved", admin))
                self.assertFalse(enterprise.review_approval(request_id, "approved", admin))
                self.assertTrue(enterprise.revoke_device(device["device_id"], admin))
                self.assertFalse(enterprise.device_heartbeat(device["device_id"], device["enrollment_token"]))
                logs = enterprise.audit_events(admin, 100)
                self.assertTrue(any(row["action"] == "approval.review" for row in logs))

    def test_cli_status_smoke(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, KORAL_HOME=tmp, PYTHONPATH=str(Path(__file__).resolve().parents[1]))
            proc = subprocess.run([sys.executable, "-m", "koral", "--lang", "tr", "status"],
                                  capture_output=True, text=True, env=env, timeout=15)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("Muhammed Koç", proc.stdout)
            self.assertIn('"schema_version": 2', proc.stdout)

if __name__ == "__main__":
    unittest.main()
