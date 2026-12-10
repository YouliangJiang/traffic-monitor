from __future__ import annotations

import io
import json
import os
import re
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import agent
import bot
import counters
import cut
import formatters
import hub
import i18n
import protocol
import report
import snapshot
import util

UTC = timezone.utc
NOW = datetime(2026, 12, 10, 12, 0, 0, tzinfo=UTC)


class OutboundBillingTests(unittest.TestCase):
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
            {"agents": {"edge-out-01": "gcp-key", "bidir-node": "bidir-key"}},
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
                "MONTHLY_CAP_BYTES": "2000",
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

    def test_snapshot_and_cutoff_honor_outbound_only_billing(self):
        start = NOW - timedelta(minutes=5)
        self.sample(start, NOW, rx=950, tx=500)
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
            out_snap = snapshot.build_snapshot(
                "eth0", 1, cap=1000, reset_set=True, billing_mode="out"
            )
            self.assertEqual(out_snap["period_rx"], 950)
            self.assertEqual(out_snap["period_tx"], 500)
            self.assertEqual(out_snap["period_total"], 1450)
            self.assertEqual(out_snap["period_billed"], 500)
            self.assertEqual(out_snap["billing_mode"], "out")
            self.assertEqual(out_snap["cut"]["want"], "pass")

            both_snap = snapshot.build_snapshot(
                "eth0", 1, cap=1000, reset_set=True, billing_mode="both"
            )
            self.assertEqual(both_snap["period_billed"], 1450)
            self.assertEqual(both_snap["cut"]["want"], "cut")

        # Once outbound itself reaches 90%, outbound-only billing arms cutoff.
        with patch.object(counters, "_iface_bytes", return_value=(950, 910)), patch.object(
            counters, "_boot_id", return_value="boot"
        ):
            counters.record_sample("eth0", NOW + timedelta(seconds=20))
        with patch.object(counters, "record_sample"), patch.object(
            report, "utcnow", return_value=NOW + timedelta(seconds=20)
        ), patch.object(snapshot.hostinfo, "collect_host", return_value=fake_host), patch.object(
            snapshot.hostinfo, "probe_services", return_value=[]
        ):
            cut_snap = snapshot.build_snapshot(
                "eth0", 1, cap=1000, reset_set=True, billing_mode="out"
            )
            self.assertEqual(cut_snap["period_billed"], 910)
            self.assertEqual(cut_snap["cut"]["want"], "cut")

    def test_hub_inventory_sync_validation_and_alerts_for_outbound_node(self):
        # Legacy inventory without billing_mode defaults cleanly to both.
        util.save_json(
            self.state / "inventory.json",
            {
                "kicked": [],
                "nodes": {
                    "hub-main": {
                        "cap_bytes": 2000,
                        "reset_day": 1,
                        "reset_time": "00:00:00",
                        "reset_set": True,
                        "iface": "eth0",
                        "enabled": True,
                        "kind": "local",
                        "note": "",
                    }
                },
            },
        )
        instance = hub.Hub()
        self.assertEqual(instance.nodes["hub-main"]["billing_mode"], "both")

        status, body = self.request(
            instance,
            "/v1/nodes",
            {
                "action": "add",
                "name": "edge-out-01",
                "cap_bytes": 1000,
                "reset_day": 1,
                "reset_time": "00:00:00",
                "reset_set": True,
                "billing_mode": "out",
                "iface": "eth0",
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["node"]["billing_mode"], "out")

        # Invalid billing_mode must be rejected without mutating cap.
        status, _ = self.request(
            instance,
            "/v1/nodes",
            {"action": "cap", "name": "edge-out-01", "cap_bytes": 5000, "billing_mode": "in"},
        )
        self.assertEqual(status, 400)
        self.assertEqual(instance.nodes["edge-out-01"]["cap_bytes"], 1000)

        # Inconsistent period_billed in snapshot is rejected.
        bad_snap = {
            "ledger_ok": True,
            "ts": NOW.isoformat(),
            "period_start": "2026-12-01T00:00:00+00:00",
            "period_end": "2027-01-01T00:00:00+00:00",
            "period_rx": 900,
            "period_tx": 200,
            "period_total": 1100,
            "period_billed": 1100,
            "billing_mode": "out",
            "today_rx": 900,
            "today_tx": 200,
            "today_total": 1100,
        }
        status, _ = self.request(
            instance,
            "/v1/sync",
            {"name": "edge-out-01", "snapshot": bad_snap, "wait": 0},
            token="gcp-key",
        )
        self.assertEqual(status, 400)

        # Legacy agent snapshot without billing_mode/period_billed is still accepted,
        # and hub computes used/pct according to hub's outbound-only policy.
        now_iso = report.utcnow().isoformat()
        legacy_snap = {
            "ledger_ok": True,
            "ts": now_iso,
            "period_start": "2026-12-01T00:00:00+00:00",
            "period_end": "2027-01-01T00:00:00+00:00",
            "period_rx": 900,
            "period_tx": 500,
            "period_total": 1400,
            "today_rx": 100,
            "today_tx": 50,
            "today_total": 150,
        }
        status, sync_resp = self.request(
            instance,
            "/v1/sync",
            {"name": "edge-out-01", "snapshot": legacy_snap, "wait": 0},
            token="gcp-key",
        )
        self.assertEqual(status, 200)
        self.assertEqual(sync_resp["billing_mode"], "out")

        node = instance.get_node("edge-out-01")
        self.assertEqual(node["billing_mode"], "out")
        self.assertEqual(node["used"], 500)
        self.assertAlmostEqual(node["pct"], 50.0)

        # 80% alert must NOT fire when rx+tx is 140% but tx is only 50%.
        with patch.object(report, "telegram_call", return_value={"ok": True}) as tg:
            instance.maybe_alerts()
            self.assertEqual(tg.call_count, 0)

        # Once tx crosses 80%, 80% alert fires.
        high_tx_snap = dict(
            legacy_snap,
            period_tx=820,
            period_total=1720,
            period_billed=820,
            billing_mode="out",
        )
        status, _ = self.request(
            instance,
            "/v1/sync",
            {"name": "edge-out-01", "snapshot": high_tx_snap, "wait": 0},
            token="gcp-key",
        )
        self.assertEqual(status, 200)
        with patch.object(report, "telegram_call", return_value={"ok": True}) as tg:
            instance.maybe_alerts()
            self.assertEqual(tg.call_count, 1)

        # Switching billing mode via API updates node calculation immediately.
        status, body = self.request(
            instance,
            "/v1/nodes",
            {"action": "billing_mode", "name": "edge-out-01", "billing_mode": "both"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["billing_mode"], "both")
        self.assertEqual(instance.get_node("edge-out-01")["used"], 1720)

    def test_agent_billing_persistence_and_env_defaults(self):
        with patch.dict(os.environ, {"BILLING_MODE": "out"}):
            cap, day, clock, reset_set, mode = agent.load_billing()
            self.assertEqual((cap, day, clock, reset_set, mode), (2000, 1, "00:00:00", True, "out"))
        agent.store_billing(1000, 1, "00:00:00", True, True, False, "out")
        with patch.dict(os.environ, {"BILLING_MODE": "both"}):
            cap, day, clock, reset_set, mode = agent.load_billing()
            self.assertEqual(mode, "out")

    def test_daily_rate_uses_outbound_only_when_configured(self):
        days = [
            report.DayBytes(day=NOW.date() - timedelta(days=1), rx=1000, tx=100),
            report.DayBytes(day=NOW.date(), rx=2000, tx=300),
        ]
        self.assertEqual(
            report.daily_rate(days, NOW.date(), 3000, 400, NOW.date() - timedelta(days=1), "out"),
            200.0,
        )
        self.assertEqual(
            report.daily_rate(days, NOW.date(), 3000, 400, NOW.date() - timedelta(days=1), "both"),
            1700.0,
        )

    def test_bot_commands_and_formatters_render_outbound_billing_clearly(self):
        calls = []

        def fake_hub(method, path, payload=None, timeout=8):
            calls.append((method, path, payload))
            if method == "GET" and path.startswith("/v1/nodes/"):
                return {"node": {"name": "edge-out-01", "svc": []}}
            if method == "GET" and path == "/v1/nodes":
                return {"nodes": []}
            return {"ok": True}

        with patch.object(bot, "hub_call", side_effect=fake_hub):
            reply = bot.handle("/add edge-out-01 cap=200G reset=1 bill=out")
            self.assertIn("仅出站", reply.text)
            add_call = next(p for m, u, p in calls if m == "POST" and u == "/v1/nodes")
            self.assertEqual(add_call["billing_mode"], "out")

            calls.clear()
            reply = bot.handle("/bill edge-out-01 out")
            self.assertIn("仅出站", reply.text)
            self.assertEqual(
                calls[0][2],
                {"action": "billing_mode", "name": "edge-out-01", "billing_mode": "out"},
            )

            calls.clear()
            bot.handle("/cap edge-out-01 300G")
            self.assertNotIn("billing_mode", calls[0][2])

            calls.clear()
            reply = bot.handle("/cap edge-out-01 300G out")
            self.assertEqual(calls[0][2]["billing_mode"], "out")
            self.assertIn("仅出站", reply.text)

        row = {
            "name": "edge-out-01",
            "enabled": True,
            "online": True,
            "cap_bytes": 200_000_000_000,
            "reset_day": 1,
            "reset_time": "00:00:00",
            "reset_set": True,
            "billing_mode": "out",
            "iface": "eth0",
            "svc": [],
            "used": 10_000_000_000,
            "pct": 5.0,
            "snapshot": {
                "iface": "eth0",
                "period_start": "2026-12-01T00:00:00+00:00",
                "period_end": "2027-01-01T00:00:00+00:00",
                "period_rx": 120_000_000_000,
                "period_tx": 10_000_000_000,
                "period_total": 130_000_000_000,
                "today_rx": 2_000_000_000,
                "today_tx": 1_000_000_000,
                "today_total": 3_000_000_000,
                "cpu_pct": 2.0,
                "mem_total": 8_000_000_000,
                "mem_available": 7_000_000_000,
                "disk_total": 50_000_000_000,
                "disk_used": 4_000_000_000,
                "disk_avail": 46_000_000_000,
                "net_rx_bps": 1000.0,
                "net_tx_bps": 500.0,
                "net_window_sec": 20.0,
                "uptime_sec": 7200.0,
                "cut": {"want": "pass", "applied": "pass", "ok": True},
            },
        }
        for lang, expected_note, expected_quota in [
            ("zh", "仅计出站：edge-out-01", "出站额度"),
            ("en", "Outbound-only billing: edge-out-01", "Outbound cap"),
        ]:
            i18n.set_lang(lang)
            overview = formatters.fleet_overview([row])
            self.assertIn("edge-out-01", overview)
            self.assertIn(expected_note, overview)
            self.assertIn("4.0G", overview)  # disk table preserved

            detail = formatters.node_detail(row)
            self.assertIn("120.00 GB", detail)
            self.assertIn("10.00 GB", detail)
            self.assertIn("130.00 GB", detail)  # raw total stays rx + tx
            self.assertIn(expected_quota, detail)
            self.assertIn("10.00 / 200 GB  (5.0%)", detail)

            today = formatters.metric_block(row, "today")
            self.assertIn("3.00 GB", today)

    def test_locale_key_and_placeholder_parity(self):
        root = Path(__file__).resolve().parent.parent / "locales"
        zh = json.loads((root / "zh.json").read_text(encoding="utf-8"))
        en = json.loads((root / "en.json").read_text(encoding="utf-8"))
        self.assertEqual(set(zh.keys()), set(en.keys()))
        field_re = re.compile(r"\{([a-zA-Z0-9_]+)(?:[:!][^}]*)?\}")
        for key in zh:
            self.assertEqual(
                set(field_re.findall(zh[key])),
                set(field_re.findall(en[key])),
                f"placeholder mismatch for {key}",
            )


if __name__ == "__main__":
    unittest.main()
