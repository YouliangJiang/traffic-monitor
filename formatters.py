#!/usr/bin/env python3
"""Telegram HTML formatters for fleet and node views."""
from __future__ import annotations

from typing import Any, Optional

import hostinfo
import i18n
import report
import util


def _short_bytes(n: int) -> str:
    n = int(n)
    if n >= 1_000_000_000_000:
        return f"{n / 1_000_000_000_000:5.2f}T"
    if n >= 1_000_000_000:
        return f"{n / 1_000_000_000:5.1f}G"
    if n >= 1_000_000:
        return f"{n / 1_000_000:5.0f}M"
    if n >= 1_000:
        return f"{n / 1_000:5.0f}K"
    return f"{n:5d}B"


def _mem_pct(snap: dict[str, Any]) -> float:
    total = float(snap.get("mem_total") or 0)
    avail = float(snap.get("mem_available") or 0)
    if total <= 0:
        return 0.0
    return max(0.0, min(100.0, 100.0 * (total - avail) / total))


def _status(row: dict[str, Any]) -> str:
    if not row.get("enabled", True):
        return "off"
    if row.get("online"):
        return "on"
    return "stale"


def _billing_mode(row: dict[str, Any]) -> str:
    try:
        return util.parse_billing_mode(str(row.get("billing_mode") or "both"))
    except ValueError:
        return "both"


def _disk_entries(snap: dict[str, Any]) -> list[dict[str, Any]]:
    raw = snap.get("disks")
    if not isinstance(raw, list):
        return []
    out: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        mount = str(item.get("mount") or "")
        total = int(item.get("total") or 0)
        if not mount or total <= 0:
            continue
        out.append({
            "mount": mount,
            "total": total,
            "used": int(item.get("used") or 0),
            "avail": int(item.get("avail") or 0),
        })
    return out


def _disk_cells_values(total: int, used: int, avail: int) -> tuple[str, str, str, str]:
    if total <= 0:
        blank = f"{'--':>7}"
        return blank, blank, blank, f"{'--':>5}"
    pct = max(0.0, min(100.0, 100.0 * used / total))
    return _short_bytes(used), _short_bytes(total), _short_bytes(avail), f"{pct:4.0f}%"


def _disk_cells(snap: dict[str, Any]) -> tuple[str, str, str, str]:
    total = int(snap.get("disk_total") or 0)
    used = int(snap.get("disk_used") or 0)
    avail = int(snap.get("disk_avail") or 0)
    return _disk_cells_values(total, used, avail)


def _disk_brief(snap: dict[str, Any]) -> str:
    total = int(snap.get("disk_total") or 0)
    used = int(snap.get("disk_used") or 0)
    if total <= 0:
        return "DISK --"
    pct = max(0.0, min(100.0, 100.0 * used / total))
    text = f"DISK {report.fmt_bytes(used)}/{report.fmt_bytes(total)} {pct:.0f}%"
    disks = _disk_entries(snap)
    if len(disks) > 1:
        parts = []
        for item in disks:
            mpct = max(0.0, min(100.0, 100.0 * item["used"] / item["total"]))
            parts.append(f"{report.h(item['mount'])} {mpct:.0f}%")
        text += "  (" + " · ".join(parts) + ")"
    return text


def fleet_overview(rows: list[dict[str, Any]], title: Optional[str] = None) -> str:
    title = title or i18n.t("fleet.title")
    if not rows:
        return i18n.t("fleet.empty", title=title)
    col = max(14, min(16, max(len(str(row.get("name") or "")) for row in rows)))
    lines = [
        f"{'node':<{col}} {'used':>7} {'cap':>6} {'pct':>5} {'cpu':>4} {'mem':>4} st",
        "-" * (col + 36),
    ]
    disk_lines = [
        f"{'node':<{col}} {'used':>7} {'total':>7} {'free':>7} {'pct':>5}",
        "-" * (col + 30),
    ]
    used_all = 0
    capped = 0
    online = 0
    outbound_nodes: list[str] = []
    for row in rows:
        snap = row.get("snapshot") or {}
        mode = _billing_mode(row)
        if mode == "out":
            outbound_nodes.append(row["name"])
        used = int(row.get("used") or 0)
        used_all += used
        cap = row.get("cap_bytes")
        if cap:
            capped += cap
        pct = row.get("pct")
        pct_s = f"{pct:4.0f}%" if pct is not None else "   --"
        cpu = float(snap.get("cpu_pct") or 0)
        mem = _mem_pct(snap)
        cap_s = "    ∞" if not cap else _short_bytes(cap)
        lines.append(
            f"{row['name'][:col]:<{col}} {_short_bytes(used):>7} {cap_s:>6} {pct_s:>5} "
            f"{cpu:3.0f}% {mem:3.0f}% {_status(row):>4}"
        )
        disk_used, disk_total, disk_free, disk_pct = _disk_cells(snap)
        disk_lines.append(
            f"{row['name'][:col]:<{col}} {disk_used:>7} {disk_total:>7} {disk_free:>7} {disk_pct:>5}"
        )
        disks = _disk_entries(snap)
        if len(disks) > 1:
            for item in disks:
                m_used, m_total, m_free, m_pct = _disk_cells_values(
                    item["total"], item["used"], item["avail"]
                )
                label = ("  " + item["mount"])[:col]
                disk_lines.append(
                    f"{label:<{col}} {m_used:>7} {m_total:>7} {m_free:>7} {m_pct:>5}"
                )
        if row.get("online") and row.get("enabled", True):
            online += 1
    cap_line = i18n.t("fleet.unlimited") if not capped else report.fmt_bytes(capped)
    outbound_note = (
        "\n"
        + i18n.t(
            "fleet.outbound_note",
            nodes=i18n.t("sep.list").join(report.h(name) for name in outbound_nodes),
        )
        if outbound_nodes
        else ""
    )
    return (
        f"{title}\n"
        f"{i18n.t('fleet.summary', online=online, total=len(rows), cap=cap_line, used=report.fmt_bytes(used_all))}\n\n"
        f"<pre>" + "\n".join(lines) + "</pre>"
        f"{outbound_note}\n\n"
        f"{i18n.t('fleet.disk_title')}\n"
        f"<pre>" + "\n".join(disk_lines) + "</pre>\n\n"
        f"{i18n.t('fleet.hint')}"
    )



def _svc_specs(row: dict[str, Any]) -> list[dict[str, Any]]:
    return list(row.get("svc") or [])


def _svc_result(row: dict[str, Any], name: str) -> dict[str, Any]:
    snap = row.get("snapshot") or {}
    for item in snap.get("svc") or []:
        if item.get("name") == name:
            return item
    return {}


def svc_line(row: dict[str, Any]) -> str:
    specs = _svc_specs(row)
    if not specs:
        return ""
    bits = []
    for spec in specs:
        name = spec.get("name") or ""
        got = _svc_result(row, name)
        ports = got.get("ports") or [{"port": p, "ok": None} for p in spec.get("ports") or []]
        marks = []
        for item in ports:
            ok = item.get("ok")
            mark = "✅" if ok else ("…" if ok is None else "❌")
            marks.append(f"{mark}{item.get('port')}")
        bits.append(f"{name} " + " ".join(marks))
    return "SVC " + " · ".join(bits)


def svc_block(row: dict[str, Any], svc_name: str) -> str:
    specs = [s for s in _svc_specs(row) if s.get("name") == svc_name]
    if not specs:
        return i18n.t("svc.not_on_node", name=report.h(row.get("name") or ""), svc=report.h(svc_name))
    spec = specs[0]
    got = _svc_result(row, svc_name)
    ports = got.get("ports") or [{"port": p, "ok": None} for p in spec.get("ports") or []]
    lines = []
    for item in ports:
        ok = item.get("ok")
        if ok is True:
            lines.append(i18n.t("svc.port_ok", port=item.get("port")))
        elif ok is False:
            lines.append(i18n.t("svc.port_down", port=item.get("port")))
        else:
            lines.append(i18n.t("svc.port_wait", port=item.get("port")))
    rss = int(got.get("rss") or 0)
    rss_s = hostinfo.fmt_mib(rss) if rss else i18n.t("host.no_proc")
    overall = i18n.t("svc.ok") if got.get("ok") else i18n.t("svc.down")
    if got.get("ok") is None and not got:
        overall = i18n.t("svc.wait")
    return i18n.t(
        "svc.block",
        name=report.h(row.get("name") or ""),
        svc=report.h(svc_name),
        status=overall,
        ports="\n".join(lines),
        rss=rss_s,
        proc=report.h(spec.get("proc") or svc_name),
    )


def first_svc_name(row: dict[str, Any]) -> str:
    specs = _svc_specs(row)
    for spec in specs:
        name = str(spec.get("name") or "")
        if name:
            return name
    return ""

def node_detail(row: dict[str, Any]) -> str:
    snap = row.get("snapshot") or {}
    if not snap:
        return i18n.t("node.no_heartbeat", name=report.h(row["name"]))
    mode = _billing_mode(row)
    cap = row.get("cap_bytes")
    rx = int(snap.get("period_rx") or 0)
    tx = int(snap.get("period_tx") or 0)
    total = int(snap.get("period_total") if snap.get("period_total") is not None else rx + tx)
    used = int(row["used"]) if row.get("used") is not None else util.billed_bytes(rx, tx, mode)
    pct = row.get("pct")
    if cap:
        table = "\n".join(
            [
                i18n.t("node.traffic_out" if mode == "out" else "node.traffic"),
                i18n.t("pre.row_in", label=i18n.t("node.in"), value=report.fmt_gb(rx)),
                i18n.t("pre.row_out", label=i18n.t("node.out"), value=report.fmt_gb(tx)),
                i18n.t("pre.row_total", label=i18n.t("node.total"), value=report.fmt_gb(total)),
                i18n.t(
                    "report.quota_out" if mode == "out" else "report.quota",
                    used=report.fmt_gb_num(used),
                    cap=int(round(cap / 1_000_000_000)),
                    pct=pct or 0,
                ),
            ]
        )
        bar = f"{report.progress_bar(pct or 0)} {(pct or 0):.1f}%\n"
        cut_info = snap.get("cut") or {}
        if not row.get("reset_set", True):
            cap_note = i18n.t("node.cut_needs_reset")
        elif cut_info.get("want") == "cut" and cut_info.get("ok") is False:
            cap_note = i18n.t("node.cut_failed")
        elif cut_info.get("applied") == "cut" and cut_info.get("ok") is True:
            cap_note = i18n.t("node.cut_active")
        elif cut_info.get("want") == "cut":
            cap_note = i18n.t("node.cut_pending")
        elif (pct or 0) < 100:
            cap_note = i18n.t("node.in_plan")
        else:
            cap_note = i18n.t("node.over_plan")
    else:
        table = "\n".join(
            [
                i18n.t("node.traffic_unlimited_out" if mode == "out" else "node.traffic_unlimited"),
                i18n.t("pre.row_in", label=i18n.t("node.in"), value=report.fmt_gb(rx)),
                i18n.t("pre.row_out", label=i18n.t("node.out"), value=report.fmt_gb(tx)),
                i18n.t("pre.row_total", label=i18n.t("node.total"), value=report.fmt_gb(total)),
            ]
        )
        bar = ""
        cap_note = i18n.t("node.unlimited_note_out" if mode == "out" else "node.unlimited_note")
    mem_used = int(snap.get("mem_total") or 0) - int(snap.get("mem_available") or 0)
    mem_total = int(snap.get("mem_total") or 0)
    net_extra = ""
    if snap.get("net_window_sec"):
        net_extra = "  " + str(int(round(float(snap.get("net_window_sec") or 0)))) + "s"
    extra_svc = svc_line(row)
    extra_svc = ("\n" + extra_svc) if extra_svc else ""
    s10, s60 = row.get("spike_10m_bytes"), row.get("spike_60m_bytes")
    w10, w60 = row.get("win_10m_used"), row.get("win_60m_used")
    spike_parts = []
    if s10 or w10 is not None:
        u10 = report.fmt_bytes(int(w10 or 0)) if w10 is not None else "--"
        spike_parts.append(f"10m {u10}/{util.format_cap(s10)}" if s10 else f"10m {u10}")
    if s60 or w60 is not None:
        u60 = report.fmt_bytes(int(w60 or 0)) if w60 is not None else "--"
        spike_parts.append(f"1h {u60}/{util.format_cap(s60)}" if s60 else f"1h {u60}")
    extra_spike = ("\n" + "WIN " + "  ".join(spike_parts)) if (s10 or s60) else ""
    return (
        i18n.t("node.header", name=report.h(row["name"]), status=_status(row)) + "\n"
        + i18n.t(
            "node.meta",
            period=i18n.t("node.period"),
            start=report.h(report.fmt_period_bound(snap.get("period_start"))),
            end=report.h(report.fmt_period_bound(snap.get("period_end"))),
            reset_label=i18n.t("node.reset"),
            reset=report.h(
                i18n.t("node.reset_unset")
                if not row.get("reset_set", True)
                else util.format_reset(int(row.get("reset_day") or 1), str(row.get("reset_time") or snap.get("reset_time") or "00:00:00"))
            ),
            nic=i18n.t("node.nic"),
            iface=report.h(row.get("iface") or snap.get("iface")),
        )
        + "\n\n"
        + f"<pre>{table}</pre>\n"
        + bar
        + f"{cap_note}\n\n"
        + f"CPU {float(snap.get('cpu_pct') or 0):.0f}%  "
        + f"MEM {hostinfo.fmt_mib(mem_used)}/{hostinfo.fmt_mib(mem_total)}  "
        + f"{_disk_brief(snap)}\n"
        + f"NET ↓{hostinfo.fmt_bps(float(snap.get('net_rx_bps') or 0))}  "
        + f"↑{hostinfo.fmt_bps(float(snap.get('net_tx_bps') or 0))}"
        + f"{net_extra}"
        + extra_spike
        + "\n"
        + f"up {hostinfo.fmt_duration(float(snap.get('uptime_sec') or 0))}"
        + extra_svc
    )


def metric_block(row: dict[str, Any], kind: str) -> str:
    snap = row.get("snapshot") or {}
    name = row["name"]
    if not snap:
        return i18n.t("node.no_data", name=report.h(name))
    if kind == "cpu":
        return i18n.t(
            "metric.cpu",
            name=report.h(name),
            pct=float(snap.get("cpu_pct") or 0),
            bar=report.progress_bar(float(snap.get("cpu_pct") or 0)),
            load=float(snap.get("load1") or 0),
            nproc=int(snap.get("nproc") or 1),
            steal=float(snap.get("steal_pct") or 0),
        )
    if kind == "mem":
        total = int(snap.get("mem_total") or 0)
        used = total - int(snap.get("mem_available") or 0)
        pct = _mem_pct(snap)
        swap_used = int(snap.get("swap_total") or 0) - int(snap.get("swap_free") or 0)
        return i18n.t(
            "metric.mem",
            name=report.h(name),
            used=hostinfo.fmt_mib(used),
            total=hostinfo.fmt_mib(total),
            pct=pct,
            bar=report.progress_bar(pct),
            swap_used=hostinfo.fmt_mib(swap_used),
            swap_total=hostinfo.fmt_mib(int(snap.get("swap_total") or 0)),
        )
    if kind == "disk":
        total = int(snap.get("disk_total") or 0) or 1
        used = int(snap.get("disk_used") or 0)
        pct = 100.0 * used / total
        disks = _disk_entries(snap)
        if len(disks) > 1:
            chunks = [
                i18n.t("metric.disk_header", name=report.h(name)),
                i18n.t(
                    "metric.disk_total",
                    used=report.fmt_bytes(used),
                    total=report.fmt_bytes(total),
                    pct=pct,
                    bar=report.progress_bar(pct),
                    avail=report.fmt_bytes(int(snap.get("disk_avail") or 0)),
                ),
            ]
            for item in disks:
                mpct = 100.0 * item["used"] / item["total"]
                chunks.append(
                    i18n.t(
                        "metric.disk_mount",
                        mount=report.h(item["mount"]),
                        used=report.fmt_bytes(item["used"]),
                        total=report.fmt_bytes(item["total"]),
                        pct=mpct,
                        bar=report.progress_bar(mpct),
                        avail=report.fmt_bytes(item["avail"]),
                    )
                )
            return "\n\n".join(chunks)
        return i18n.t(
            "metric.disk",
            name=report.h(name),
            used=report.fmt_bytes(used),
            total=report.fmt_bytes(total),
            pct=pct,
            bar=report.progress_bar(pct),
            avail=report.fmt_bytes(int(snap.get("disk_avail") or 0)),
        )
    if kind == "net":
        window = float(snap.get("net_window_sec") or 0)
        window_s = i18n.t("metric.net_avg", sec=window) if window >= 1 else i18n.t("metric.net_avg_none")
        return i18n.t(
            "metric.net",
            name=report.h(name),
            rx=hostinfo.fmt_bps(float(snap.get("net_rx_bps") or 0)),
            tx=hostinfo.fmt_bps(float(snap.get("net_tx_bps") or 0)),
            window=f"{window_s}. {i18n.t('metric.net_hint')}",
        )
    if kind == "today":
        return i18n.t(
            "metric.today_out" if _billing_mode(row) == "out" else "metric.today",
            name=report.h(name),
            rx=report.fmt_gb(int(snap.get("today_rx") or 0)),
            tx=report.fmt_gb(int(snap.get("today_tx") or 0)),
            total=report.fmt_gb(int(snap.get("today_total") or 0)),
        )
    if kind == "xray":
        svc_name = first_svc_name(row)
        if not svc_name:
            return i18n.t("svc.not_configured", name=report.h(name))
        return svc_block(row, svc_name)
    if kind == "uptime":
        return i18n.t(
            "metric.uptime",
            name=report.h(name),
            uptime=hostinfo.fmt_duration(float(snap.get("uptime_sec") or 0)),
            hostname=report.h(snap.get("hostname") or ""),
        )
    return node_detail(row)


def nic_result(name: str, data: dict[str, Any], row: Optional[dict[str, Any]] = None) -> str:
    seconds = float(data.get("seconds") or 0)
    iface = str(data.get("iface") or (row or {}).get("iface") or "eth0")
    return (
        i18n.t("nic.title", name=report.h(name), seconds=seconds, iface=report.h(iface))
        + "\n\n<pre>"
        + i18n.t(
            "nic.row_in",
            bps=hostinfo.fmt_bps(float(data.get("rx_bps") or 0)),
            nbytes=report.fmt_bytes(int(data.get("rx_bytes") or 0)),
        )
        + "\n"
        + i18n.t(
            "nic.row_out",
            bps=hostinfo.fmt_bps(float(data.get("tx_bps") or 0)),
            nbytes=report.fmt_bytes(int(data.get("tx_bytes") or 0)),
        )
        + "</pre>\n"
        + i18n.t("nic.hint")
    )


def bw_result(name: str, data: dict[str, Any]) -> str:
    rx_bps = float(data.get("rx_bps") or 0)
    tx_bps = float(data.get("tx_bps") or 0)
    down_sec = float(data.get("down_sec") or data.get("seconds") or 0)
    up_sec = float(data.get("up_sec") or 0)
    extra = ""
    if data.get("up_error") or (tx_bps <= 0 and up_sec <= 0):
        reason = data.get("up_error") or i18n.t("speed.up_timeout")
        extra = i18n.t("speed.up_fail", reason=report.h(reason))
    return (
        i18n.t("speed.title", name=report.h(name))
        + "\n\n<pre>"
        + i18n.t(
            "speed.row_down",
            bps=hostinfo.fmt_bps(rx_bps),
            nbytes=report.fmt_bytes(int(data.get("rx_bytes") or 0)),
            sec=down_sec,
        )
        + "\n"
        + i18n.t(
            "speed.row_up",
            bps=hostinfo.fmt_bps(tx_bps),
            nbytes=report.fmt_bytes(int(data.get("tx_bytes") or 0)),
            sec=up_sec,
        )
        + "\n</pre>\n"
        + i18n.t("speed.hint")
        + extra
    )


def rtt_result(name: str, data: dict[str, Any]) -> str:
    lines = []
    for item in data.get("regions") or []:
        label = i18n.t(f"rtt.region.{item.get('id')}")
        if item.get("received") and item.get("avg_ms") is not None:
            value = f"{float(item['avg_ms']):.0f} ms"
            loss = int(item.get("loss_pct") or 0)
            if loss:
                value += f"  ({loss}%)"
        else:
            value = i18n.t("rtt.none")
        lines.append(f"{label}  {value}")
    body = "\n".join(lines) if lines else i18n.t("rtt.none")
    return (
        i18n.t("rtt.title", name=report.h(name))
        + "\n\n<pre>"
        + body
        + "</pre>\n"
        + i18n.t("rtt.hint")
    )


def add_help(
    name: str,
    hub_url: str,
    cap_text: str,
    reset_day: int,
    reset_time: str = "00:00:00",
    billing_mode: str = "both",
) -> str:
    return i18n.t(
        "add.done",
        name=report.h(name),
        cap=report.h(cap_text),
        reset=report.h(util.format_reset(reset_day, reset_time)),
        billing=report.h(util.format_billing_mode(billing_mode)),
        hub=report.h(hub_url),
    )
