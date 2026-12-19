from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import bot
import counters
import formatters
import hub
import i18n
import protocol
import report
import snapshot
import util

UTC = timezone.utc
NOW = datetime(2026, 12, 19, 12, 0, 0, tzinfo=UTC)


class ShortWindowSpikeAlertTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.state = self.root / "app"
        self.state.mkdir()
        self.cut_state = self.root / "root-cut"
        self.cut_state.mkdir(mode=0o755)
        self.auth = self.root / "agents.json"
        util.save_json(
            self.auth,
            {"agents": {"edge-out-01": "edge-key", "legacy-node": "legacy-key"}},
        )
        self.env = patch.dict(
            os.environ,
            {
                "STATE_DIRECTORY": str(self.state),
                "TRAFFIC_MONITOR_STATE_DIR": str(self.state),
                "TRAFFIC_CUT_STATE_DIR": str(self.cut_state),
                "ADMIN_TOKEN": "admin-key",
                "AGENT_AUTH_FILE": str(self.auth),
                "NODE_NAME": "hub-main",
                "ROLE": "hub",
                "MONTHLY_CAP_BYTES": "2000000000000",
                "BILLING_RESET_DAY": "1",
                "TELEGRAM_BOT_TOKEN": "not-transmitted",
                "TELEGRAM_CHAT_ID": "1",
                "UI_LANG": "zh",
            },
        )
        self.env.start()
        self.tz = patch.object(util, "local_tz", return_value=UTC)
        self.tz.start()

    def tearDown(self):
        self.tz.stop()
        self.env.stop()
        self.temp.cleanup()

    def request(self, instance, path, body=None, token="admin-key"):
        handler = object.__new__(hub.HubHandler)
        raw = json.dumps(body or {}).encode()
        handler.path = path
        handler.headers = {
            "Authorization": "Bearer " + token,
            "Content-Length": str(len(raw)),
        }
        handler.rfile = io.BytesIO(raw)
        result = []
        handler._send = lambda status, payload: result.append((status, payload))
        with patch.object(hub, "HUB", instance):
            handler.do_POST() if body is not None else handler.do_GET()
        return result[-1]

    def sample(self, start, end, rx, tx):
        with patch.object(counters, "_iface_bytes", return_value=(0, 0)), patch.object(
            counters, "_boot_id", return_value="boot"
        ):
            counters.record_sample("eth0", start)
        with patch.object(counters, "_iface_bytes", return_value=(rx, tx)), patch.object(
            counters, "_boot_id", return_value="boot"
        ):
            counters.record_sample("eth0", end)

    def make_snap(self, now_dt, rx, tx, **extra):
        mode = extra.pop("billing_mode", "out")
        base = {
            "iface": "eth0",
            "ts": now_dt.isoformat(),
            "period_start": "2026-12-01T00:00:00+00:00",
            "period_end": "2027-01-01T00:00:00+00:00",
            "period_rx": rx,
            "period_tx": tx,
            "period_total": rx + tx,
            "period_billed": tx if mode == "out" else rx + tx,
            "billing_mode": mode,
            "today_rx": rx,
            "today_tx": tx,
            "today_total": rx + tx,
            "ledger_ok": True,
            "bootstrap_applied": False,
            "cpu_pct": 5.0,
            "steal_pct": 0.0,
            "load1": 0.2,
            "nproc": 2,
            "mem_total": 8_000_000_000,
            "mem_available": 6_000_000_000,
            "swap_total": 0,
            "swap_free": 0,
            "disk_total": 50_000_000_000,
            "disk_used": 5_000_000_000,
            "disk_avail": 45_000_000_000,
            "net_rx_bps": 1000.0,
            "net_tx_bps": 50_000_000.0,
            "net_window_sec": 20.0,
            "uptime_sec": 3600.0,
            "svc": [],
            "hostname": "app-host-01",
            "cut": {"want": "pass", "applied": "pass", "ok": True},
        }
        base.update(extra)
        return protocol.snapshot(base)

    def test_snapshot_reports_exact_10m_and_60m_windows(self):
        self.sample(NOW - timedelta(minutes=30), NOW - timedelta(minutes=20), rx=100, tx=200)
        with patch.object(counters, "_iface_bytes", return_value=(150, 500)), patch.object(
            counters, "_boot_id", return_value="boot"
        ):
            counters.record_sample("eth0", NOW)
        fake_host = type(
            "Host",
            (),
            {
                "cpu_pct": 1.0,
                "steal_pct": 0.0,
                "load1": 0.1,
                "nproc": 2,
                "mem_total": 8_000_000_000,
                "mem_available": 7_000_000_000,
                "swap_total": 0,
                "swap_free": 0,
                "disk_total": 50_000_000_000,
                "disk_used": 4_000_000_000,
                "disk_avail": 46_000_000_000,
                "net_rx_bps": 100.0,
                "net_tx_bps": 50.0,
                "net_window_sec": 20.0,
                "uptime_sec": 3600.0,
                "hostname": "app-host-01",
            },
        )()
        with patch.object(counters, "record_sample"), patch.object(
            report, "utcnow", return_value=NOW
        ), patch.object(snapshot.hostinfo, "collect_host", return_value=fake_host), patch.object(
            snapshot.hostinfo, "probe_services", return_value=[]
        ):
            snap = snapshot.build_snapshot("eth0", 1, cap=None, reset_set=True, billing_mode="out")
            validated = protocol.snapshot(snap)
            self.assertEqual(validated["win_60m_rx"], 150)
            self.assertEqual(validated["win_60m_tx"], 500)
            self.assertGreater(validated["win_10m_tx"], 0)
            self.assertLessEqual(validated["win_10m_tx"], 300)

    def test_spike_alert_fires_once_with_cooldown_and_never_cuts(self):
        instance = hub.Hub()
        instance.add_node("edge-out-01", cap=None, reset_day=1, iface="eth0", billing_mode="out")
        status, payload = self.request(
            instance,
            "/v1/nodes",
            {
                "action": "spike",
                "name": "edge-out-01",
                "spike_10m_bytes": 10_000_000_000,
                "spike_60m_bytes": 30_000_000_000,
            },
        )
        self.assertEqual(status, 200)
        self.assertTrue(payload["ok"])

        now_ts = datetime.now(UTC)
        snap = self.make_snap(
            now_ts,
            rx=50_000_000_000,
            tx=12_000_000_000,
            win_10m_rx=40_000_000_000,
            win_10m_tx=11_000_000_000,
            win_60m_rx=50_000_000_000,
            win_60m_tx=12_000_000_000,
            billing_mode="out",
        )
        instance.put_snapshot("edge-out-01", snap)

        sent = []
        with patch.object(report, "send_telegram", side_effect=lambda t, c, msg: sent.append(msg)):
            instance.maybe_alerts()
            instance.maybe_alerts()  # cooldown must suppress duplicate

        self.assertEqual(len(sent), 1)
        self.assertIn("edge-out-01", sent[0])
        self.assertIn("10 分钟", sent[0])
        self.assertIn("未触发自动断流", sent[0])
        # Alert-only guarantee: never writes cut-desired.json
        self.assertFalse((self.state / "cut-desired.json").exists())

    def test_legacy_agent_ring_buffer_fallback_computes_windows(self):
        instance = hub.Hub()
        instance.add_node("legacy-node", cap=100_000_000_000, reset_day=1, iface="eth0", billing_mode="both")
        instance.set_spike("legacy-node", 5_000_000_000, 20_000_000_000)

        now_dt = datetime.now(UTC)
        s1 = self.make_snap(now_dt - timedelta(minutes=3), rx=1_000_000_000, tx=1_000_000_000, billing_mode="both")
        s2 = self.make_snap(now_dt, rx=4_000_000_000, tx=4_000_000_000, billing_mode="both")
        instance.put_snapshot("legacy-node", s1)
        instance.put_snapshot("legacy-node", s2)

        row = instance.get_node("legacy-node")
        self.assertEqual(row["win_10m_used"], 6_000_000_000)
        self.assertEqual(row["win_60m_used"], 6_000_000_000)

    def test_bot_spike_command_and_detail_formatting(self):
        calls = []
        sample_row = {
            "name": "edge-out-01",
            "enabled": True,
            "online": True,
            "cap_bytes": 500_000_000_000,
            "spike_10m_bytes": 10_000_000_000,
            "spike_60m_bytes": 30_000_000_000,
            "win_10m_used": 2_500_000_000,
            "win_60m_used": 8_000_000_000,
            "reset_day": 9,
            "reset_time": "00:00:00",
            "reset_set": True,
            "billing_mode": "out",
            "iface": "eth0",
            "svc": [],
            "used": 10_000_000_000,
            "pct": 2.0,
            "snapshot": self.make_snap(NOW, rx=10_000_000_000, tx=10_000_000_000),
        }

        def fake_hub(method, path, body=None, timeout=15):
            calls.append((method, path, body))
            if path.startswith("/v1/nodes"):
                return {"nodes": [sample_row], "ok": True}
            return {"ok": True}

        with patch.object(bot, "hub_call", side_effect=fake_hub):
            for lang in ("zh", "en"):
                i18n.set_lang(lang)
                list_reply = bot.handle("/spike")
                self.assertIn("edge-out-01", list_reply.text)
                self.assertIn("10m", list_reply.text)
                set_reply = bot.handle("/spike edge-out-01 10G 30G")
                self.assertIn("edge-out-01", set_reply.text)
                off_reply = bot.handle("/spike edge-out-01 off")
                self.assertIn("edge-out-01", off_reply.text)
                detail = formatters.node_detail(sample_row)
                self.assertIn("WIN 10m", detail)
                self.assertIn("1h", detail)
                self.assertNotIn("spike.", list_reply.text)
                self.assertNotIn("spike.", set_reply.text)
                self.assertNotIn("spike.", off_reply.text)


if __name__ == "__main__":
    unittest.main()
