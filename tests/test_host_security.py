import json
import os
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import security_events as security
import security_formatters as formatting
import util


def host_event(kind="ssh_success_unrecognized", identity="1" * 64, severity="high"):
    details = {"module": security.HOST_KINDS[kind], "reason": "fixture_requires_review"}
    if kind in {"ssh_success_unrecognized", "ssh_success_new_source"}:
        details.update(user="fixture", auth_method="publickey", key_fingerprint="SHA256:" + "A" * 43)
    return {
        "schema_version": 1, "provider": "xray_honeypot", "event_id": identity,
        "event": kind, "severity": severity,
        "first_seen": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "last_seen": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "target_ip": "192.0.2.10", "target_port": 22 if details["module"] == "ssh_auth" else 3478,
        "probe_source_ips": ["198.51.100.10"], "host_evidence": details,
    }


class HostSecurityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.env = patch.dict(os.environ, {
            "TRAFFIC_MONITOR_STATE_DIR": str(self.root), "UI_LANG": "zh",
            "SECURITY_NOTIFY_MEDIUM_KINDS": "", "NODE_NAME": "fixture",
        })
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.temp.cleanup()

    def test_all_optional_event_kinds_are_accepted(self):
        for number, kind in enumerate(security.HOST_KINDS):
            value = host_event(kind, f"{number:064x}")
            normalized = security.normalize(value)
            self.assertEqual(normalized["host_evidence"]["module"], security.HOST_KINDS[kind])
            self.assertEqual(normalized["event_id"], value["event_id"])

    def test_host_evidence_is_strict_and_has_no_raw_payload_escape(self):
        for detail in [
            {"module": "ssh_auth", "raw_message": "not-for-export"},
            {"module": "stun_turn"},
            {"module": "ssh_auth", "user": "fixture\nforged", "auth_method": "publickey"},
            {"module": "ssh_auth", "counters": {"binding_requests": True}},
            {"module": "ssh_auth", "counters": {"binding_requests": -1}},
            {"module": "ssh_auth", "key_fingerprint": "not-a-fingerprint"},
        ]:
            with self.assertRaises(ValueError):
                security.normalize(dict(host_event(), host_evidence=detail))
        value = host_event()
        value["event"] = "tls_unexpected_sni"
        with self.assertRaises(ValueError):
            security.normalize(value)

    def test_host_events_resume_and_deduplicate_in_existing_outbox(self):
        log = self.root / "events.jsonl"
        log.write_text("", encoding="utf-8")
        reader = security.EventReader(log, self.root / "status.json")
        reader.scan()
        with log.open("a", encoding="utf-8") as file:
            file.write(json.dumps(host_event()) + "\n")
        reader.scan()
        self.assertFalse(reader.batch()[0]["backfill"])
        restarted = security.EventReader(log, self.root / "status.json")
        restarted.scan()
        store = security.EventStore()
        store.ingest("fixture", restarted.batch(), {})
        store.ingest("fixture", restarted.batch(), {})
        self.assertEqual(len(store.recent()), 1)
        self.assertEqual(store.pending()["id"], "1" * 64)
        restarted.acknowledge(["1" * 64])
        self.assertEqual(restarted.batch(), [])

    def test_medium_notification_is_explicit_and_backfill_stays_quiet(self):
        value = host_event("ssh_success_new_source", severity="medium")
        self.assertFalse(security.immediate_security_notification(value))
        with patch.dict(os.environ, {"SECURITY_NOTIFY_MEDIUM_KINDS": "ssh_success_new_source,turn_allocation_new_source"}):
            self.assertTrue(security.immediate_security_notification(value))
            self.assertFalse(security.immediate_security_notification(dict(value, backfill=True)))
            self.assertFalse(security.immediate_security_notification(host_event("stun_binding_surge", severity="medium")))
            store = security.EventStore()
            store.ingest("fixture", [value], {})
            self.assertEqual(store.pending()["id"], value["event_id"])

    def test_unknown_status_fields_cannot_export_credentials(self):
        raw = {
            "running": True, "updated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "host_monitoring": {"enabled": True, "state_available": True,
                                "ssh_auth": {"enabled": True, "available": True, "accepted": 1, "cursor_present": True},
                                "stun_turn": {"enabled": True, "binding_requests": 10, "duplicate_control_responses": 1}},
        }
        path = self.root / "status.json"
        util.save_json(path, raw)
        reader = security.EventReader(self.root / "events.jsonl", path)
        status = reader.status()
        self.assertTrue(status["host_monitoring"]["ssh_auth"]["available"])
        store = security.EventStore()
        store.ingest("fixture", [], status)
        self.assertEqual(store.sensor("fixture")["host_monitoring"]["stun_turn"]["binding_requests"], 10)
        raw["host_monitoring"]["raw_message"] = "not-for-export"
        util.save_json(path, raw)
        safe = reader.status()
        self.assertFalse(safe["host_monitoring"]["state_available"])
        self.assertNotIn("not-for-export", json.dumps(safe))

    def test_localized_host_messages_do_not_claim_replay_or_compromise(self):
        value = host_event("ssh_success_new_source", severity="medium")
        value["host_evidence"]["user"] = "<fixture>"
        text = formatting.notification("fixture", value)
        self.assertIn("SSH", text)
        self.assertIn("&lt;fixture&gt;", text)
        self.assertNotIn("<fixture>", text)
        self.assertNotIn("0 次连接", text)
        self.assertNotIn("REALITY", text)
        self.assertIn("尚未证明", text)
        stun = host_event("stun_binding_surge", "2" * 64, "medium")
        stun["host_evidence"]["counters"] = {"binding_requests": 1000, "binding_responses": 900, "reply_wire_bytes": 262144, "source_groups": 30}
        self.assertIn("Binding", formatting.notification("fixture", stun))
        self.assertIn("262.14 KB", formatting.notification("fixture", stun))


if __name__ == "__main__":
    unittest.main()
