from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import formatters
import hostinfo
import i18n
import protocol
import util


class MultiDiskTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.env = patch.dict(
            os.environ,
            {
                "STATE_DIRECTORY": str(self.root),
                "TRAFFIC_MONITOR_STATE_DIR": str(self.root),
                "UI_LANG": "zh",
            },
        )
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.temp.cleanup()

    def test_collect_disks_includes_data_disk_and_filters_noise(self):
        mountinfo = self.root / "mountinfo"
        mountinfo.write_text(
            "\n".join(
                [
                    "534 363 8:2 / / ro,relatime shared:198 master:1 - xfs /dev/sda2 rw,seclabel,noquota",
                    "559 534 8:1 / /boot/efi ro,relatime shared:303 master:43 - vfat /dev/sda1 rw,fmask=0077",
                    "560 534 8:16 / /data ro,relatime shared:304 master:220 - ext4 /dev/sdb rw,seclabel,discard",
                    "561 534 8:32 / /mnt/extra\\040disk ro,relatime shared:305 - ext4 /dev/sdc rw",
                    "556 534 8:2 /tmp/systemd-private-x/tmp /tmp rw,relatime - xfs /dev/sda2 rw",
                    "573 534 8:2 /var/lib/traffic-monitor /var/lib/traffic-monitor rw,relatime - xfs /dev/sda2 rw",
                    "574 534 8:2 /var/lib/containers/storage/overlay /var/lib/containers/storage/overlay ro - xfs /dev/sda2 rw",
                    "660 534 0:41 / /var/lib/containers/storage/overlay/abc/merged ro - overlay overlay rw",
                    "747 534 0:38 / /lhcos-data ro,nosuid,nodev - fuse.cosfs cosfs rw,allow_other",
                    "748 534 0:34 / /var/lib/nfs/rpc_pipefs ro - rpc_pipefs sunrpc rw",
                    "749 534 7:0 / /snap/core/1 ro - squashfs /dev/loop0 ro",
                    "750 534 11:0 / /mnt/cdrom ro - iso9660 /dev/sr0 ro",
                    "751 534 0:51 /@data /btrfs-pool ro - btrfs /dev/sdd rw",
                    "752 534 0:52 /@backup /btrfs-pool/backup ro - btrfs /dev/sdd rw",
                    "753 534 8:48 / /restricted ro - ext4 /dev/sde rw",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        sizes = {
            "/": (50_000_000_000, 4_000_000_000, 46_000_000_000),
            "/data": (100_000_000_000, 24_576, 99_999_975_424),
            "/mnt/extra disk": (20_000_000_000, 1_000_000_000, 19_000_000_000),
            "/btrfs-pool": (30_000_000_000, 5_000_000_000, 25_000_000_000),
        }

        def fake_disk(path="/"):
            if path == "/restricted":
                raise PermissionError("denied")
            return sizes[path]

        with patch.object(hostinfo, "_disk", side_effect=fake_disk), patch.object(
            hostinfo, "_canonical_dev_source", side_effect=lambda s: s
        ):
            disks = hostinfo.collect_disks(str(mountinfo))

        self.assertEqual(
            [item["mount"] for item in disks],
            ["/", "/btrfs-pool", "/data", "/mnt/extra disk"],
        )
        self.assertEqual(sum(item["total"] for item in disks), 200_000_000_000)

    def test_protocol_validates_disks_array_and_keeps_legacy_compat(self):
        base = {
            "ledger_ok": True,
            "ts": "2026-12-11T06:00:00+00:00",
            "period_start": "2026-12-09T00:00:00+00:00",
            "period_end": "2027-01-09T00:00:00+00:00",
            "period_rx": 100,
            "period_tx": 50,
            "period_total": 150,
            "today_rx": 10,
            "today_tx": 5,
            "today_total": 15,
            "disk_total": 150_000_000_000,
            "disk_used": 4_000_024_576,
            "disk_avail": 145_999_975_424,
        }
        # Legacy snapshot without disks stays valid.
        protocol.snapshot(dict(base))

        # Matching multi-disk snapshot passes.
        good = dict(
            base,
            disks=[
                {"mount": "/", "total": 50_000_000_000, "used": 4_000_000_000, "avail": 46_000_000_000},
                {"mount": "/data", "total": 100_000_000_000, "used": 24_576, "avail": 99_999_975_424},
            ],
        )
        protocol.snapshot(good)

        # Inconsistent totals are rejected.
        with self.assertRaises(ValueError):
            protocol.snapshot(dict(good, disk_total=50_000_000_000))

        # Duplicate mount or bad mount is rejected.
        with self.assertRaises(ValueError):
            protocol.snapshot(
                dict(
                    base,
                    disk_total=100,
                    disk_used=10,
                    disk_avail=90,
                    disks=[
                        {"mount": "/", "total": 50, "used": 5, "avail": 45},
                        {"mount": "/", "total": 50, "used": 5, "avail": 45},
                    ],
                )
            )
        with self.assertRaises(ValueError):
            protocol.snapshot(
                dict(
                    base,
                    disk_total=50,
                    disk_used=60,
                    disk_avail=0,
                    disks=[{"mount": "/", "total": 50, "used": 60, "avail": 0}],
                )
            )

    def test_formatters_render_multi_disk_overview_detail_and_metric(self):
        multi = {
            "name": "edge-out-01",
            "enabled": True,
            "online": True,
            "cap_bytes": 500_000_000_000,
            "reset_day": 9,
            "reset_time": "00:00:00",
            "reset_set": True,
            "billing_mode": "out",
            "iface": "eth0",
            "svc": [],
            "used": 24_000_000,
            "pct": 0.0,
            "snapshot": {
                "iface": "eth0",
                "period_start": "2026-12-09T00:00:00+00:00",
                "period_end": "2027-01-09T00:00:00+00:00",
                "period_rx": 380_000_000,
                "period_tx": 24_000_000,
                "period_total": 404_000_000,
                "today_rx": 10_000_000,
                "today_tx": 2_000_000,
                "today_total": 12_000_000,
                "cpu_pct": 1.0,
                "mem_total": 8_000_000_000,
                "mem_available": 7_000_000_000,
                "disk_total": 158_500_000_000,
                "disk_used": 3_950_024_576,
                "disk_avail": 154_530_000_000,
                "disks": [
                    {"mount": "/", "total": 53_410_000_000, "used": 3_950_000_000, "avail": 49_460_000_000},
                    {"mount": "/data", "total": 105_090_000_000, "used": 24_576, "avail": 105_070_000_000},
                ],
                "net_rx_bps": 1000.0,
                "net_tx_bps": 1000.0,
                "net_window_sec": 20.0,
                "uptime_sec": 3600.0,
                "cut": {"want": "pass", "applied": "pass", "ok": True},
            },
        }
        single = {
            "name": "hub-main",
            "enabled": True,
            "online": True,
            "cap_bytes": 2_000_000_000_000,
            "reset_day": 27,
            "reset_time": "00:00:00",
            "reset_set": True,
            "billing_mode": "both",
            "iface": "eth0",
            "svc": [],
            "used": 100_000_000_000,
            "pct": 5.0,
            "snapshot": {
                "iface": "eth0",
                "period_start": "2026-11-27T00:00:00+00:00",
                "period_end": "2026-12-27T00:00:00+00:00",
                "period_rx": 50_000_000_000,
                "period_tx": 50_000_000_000,
                "period_total": 100_000_000_000,
                "today_rx": 1_000_000,
                "today_tx": 1_000_000,
                "today_total": 2_000_000,
                "cpu_pct": 1.0,
                "mem_total": 1_000_000_000,
                "mem_available": 500_000_000,
                "disk_total": 42_930_000_000,
                "disk_used": 20_100_000_000,
                "disk_avail": 22_830_000_000,
                "disks": [
                    {"mount": "/", "total": 42_930_000_000, "used": 20_100_000_000, "avail": 22_830_000_000},
                ],
                "net_rx_bps": 1000.0,
                "net_tx_bps": 1000.0,
                "net_window_sec": 20.0,
                "uptime_sec": 3600.0,
                "cut": {"want": "pass", "applied": "pass", "ok": True},
            },
        }
        for lang, total_label in [("zh", "总计"), ("en", "Total")]:
            i18n.set_lang(lang)
            overview = formatters.fleet_overview([multi, single])
            self.assertIn("158.5G", overview)
            self.assertIn("  /data", overview)
            self.assertIn("105.1G", overview)
            # Single-disk node should not emit redundant indented sub-row.
            self.assertEqual(overview.count("\n  / "), 1)

            detail = formatters.node_detail(multi)
            self.assertIn("DISK 3.95 GB/158.50 GB 2%  (/ 7% · /data 0%)", detail)

            disk_view = formatters.metric_block(multi, "disk")
            self.assertIn(total_label, disk_view)
            self.assertIn("<code>/</code>", disk_view)
            self.assertIn("<code>/data</code>", disk_view)
            self.assertIn("105.09 GB", disk_view)


if __name__ == "__main__":
    unittest.main()
