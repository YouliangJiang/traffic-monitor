#!/usr/bin/env python3
"""Build a compact JSON snapshot for hub heartbeats."""
from __future__ import annotations

from datetime import timedelta
from typing import Any, Optional

import counters
import cut
import hostinfo
import report
import util


def build_snapshot(
    iface: str,
    reset_day: int,
    services: Optional[list[dict[str, Any]]] = None,
    reset_time: str = "00:00:00",
    cap: Optional[int] = None,
    reset_set: bool = True,
    allow_cut: bool = True,
    billing_mode: str = "both",
) -> dict[str, Any]:
    bootstrap = util.load_json(util.state_dir() / "bootstrap.json")
    try:
        reset_time = util.parse_reset_time(reset_time)
    except ValueError:
        reset_time = "00:00:00"
    try:
        mode = util.parse_billing_mode(billing_mode)
    except ValueError:
        mode = "both"
    snap = report.collect_snapshot(iface, reset_day, bootstrap, reset_time=reset_time, billing_mode=mode)
    host = hostinfo.collect_host(iface)
    period_total = snap.period_rx + snap.period_tx
    billed = util.billed_bytes(snap.period_rx, snap.period_tx, mode)
    win_10m_rx, win_10m_tx = (0, 0)
    win_60m_rx, win_60m_tx = (0, 0)
    if snap.ledger_ok:
        try:
            win_10m_rx, win_10m_tx = counters.sum_between(snap.now - timedelta(minutes=10), snap.now)
            win_60m_rx, win_60m_tx = counters.sum_between(snap.now - timedelta(minutes=60), snap.now)
        except Exception:
            win_10m_rx = win_10m_tx = win_60m_rx = win_60m_tx = 0
    cut_state = cut.sync_desired(
        billed,
        cap,
        reset_day,
        snap.period_key,
        reset_time=reset_time,
        reset_set=reset_set,
        allow_cut=allow_cut,
    )
    return {
        "iface": iface,
        "ts": snap.now.isoformat(),
        "period_start": snap.period_start.isoformat(),
        "period_end": snap.period_end.isoformat(),
        "period_rx": snap.period_rx,
        "period_tx": snap.period_tx,
        "period_total": period_total,
        "period_billed": billed,
        "billing_mode": mode,
        "today_rx": snap.today.rx,
        "today_tx": snap.today.tx,
        "today_total": snap.today.total,
        "win_10m_rx": int(win_10m_rx),
        "win_10m_tx": int(win_10m_tx),
        "win_60m_rx": int(win_60m_rx),
        "win_60m_tx": int(win_60m_tx),
        "ledger_ok": snap.ledger_ok,
        "bootstrap_applied": snap.bootstrap_applied,
        "cpu_pct": host.cpu_pct,
        "steal_pct": host.steal_pct,
        "load1": host.load1,
        "nproc": host.nproc,
        "mem_total": host.mem_total,
        "mem_available": host.mem_available,
        "swap_total": host.swap_total,
        "swap_free": host.swap_free,
        "disk_total": host.disk_total,
        "disk_used": host.disk_used,
        "disk_avail": host.disk_avail,
        "disks": list(getattr(host, "disks", None) or []),
        "net_rx_bps": host.net_rx_bps,
        "net_tx_bps": host.net_tx_bps,
        "net_window_sec": host.net_window_sec,
        "uptime_sec": host.uptime_sec,
        "svc": hostinfo.probe_services(services or []),
        "hostname": host.hostname,
        "cut": cut_state,
        "reset_time": reset_time,
    }
