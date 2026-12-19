#!/usr/bin/env python3
"""Telegram fleet bot. Talks to local hub; only the configured chat can control it."""
from __future__ import annotations

import queue
from datetime import datetime
import re
import sys
import threading
import time
import traceback
import urllib.error
from typing import Any, Optional

import formatters
import i18n
import report
import util
import security_formatters
from urllib.parse import urlencode

COMMAND_KEYS = [
    "all",
    "nodes",
    "go",
    "traffic",
    "today",
    "cpu",
    "mem",
    "disk",
    "net",
    "bw",
    "rtt",
    "xray",
    "svc",
    "security",
    "uptime",
    "add",
    "cap",
    "spike",
    "bill",
    "reset",
    "kick",
    "off",
    "on",
    "help",
    "lang",
]

ALIASES = {
    "/start": "help",
    "/help": "help",
    "/all": "all",
    "/host": "all",
    "/status": "all",
    "/nodes": "nodes",
    "/list": "nodes",
    "/go": "go",
    "/get": "go",
    "/traffic": "traffic",
    "/today": "today",
    "/cpu": "cpu",
    "/mem": "mem",
    "/memory": "mem",
    "/disk": "disk",
    "/net": "net",
    "/bw": "bw",
    "/speed": "bw",
    "/rtt": "rtt",
    "/latency": "rtt",
    "/ping": "rtt",
    "/xray": "xray",
    "/security": "security",
    "/alerts": "security",
    "/svc": "svc",
    "/service": "svc",
    "/uptime": "uptime",
    "/add": "add",
    "/cap": "cap",
    "/spike": "spike",
    "/burst": "spike",
    "突增": "spike",
    "/bill": "bill",
    "/billing": "bill",
    "/reset": "reset",
    "/kick": "kick",
    "/remove": "kick",
    "/on": "on",
    "/enable": "on",
    "/off": "off",
    "/disable": "off",
    "帮助": "help",
    "总览": "all",
    "节点": "nodes",
    "带宽": "bw",
    "延迟": "rtt",
    "流量": "traffic",
    "计费": "bill",
    "/lang": "lang",
    "/en": "lang_en",
    "/zh": "lang_zh",
    "english": "lang_en",
    "中文": "lang_zh",
}

ALLOWED_UPDATES = ["message", "callback_query"]
METRIC_KINDS = {"cpu", "mem", "disk", "net", "today", "xray", "uptime", "traffic"}


def bot_commands() -> list[dict[str, str]]:
    return [{"command": key, "description": i18n.t(f"cmd.{key}")} for key in COMMAND_KEYS]


def kind_label(kind: str) -> str:
    return i18n.t(f"kind.{kind}") if kind else kind


class Reply:
    def __init__(self, text: str, markup: Optional[dict[str, Any]] = None) -> None:
        self.text = text
        self.markup = markup


def hub_base() -> str:
    return util.env_opt("HUB_URL", "https://127.0.0.1:8788").rstrip("/")


def fleet_token() -> str:
    return util.env("ADMIN_TOKEN")


def public_hub() -> str:
    return util.env_opt("FLEET_PUBLIC_URL") or f"https://{report.host_label()}:{util.env_int('HUB_PORT', 8788)}"


def hub_call(
    method: str,
    path: str,
    payload: Optional[dict[str, Any]] = None,
    timeout: int = 8,
) -> dict[str, Any]:
    return util.http_json(method, hub_base() + path, fleet_token(), payload, timeout)


def nodes(include_disabled: bool = True) -> list[dict[str, Any]]:
    rows = hub_call("GET", "/v1/nodes").get("nodes") or []
    if include_disabled:
        return rows
    return [row for row in rows if row.get("enabled", True)]


def node_named(name: str) -> dict[str, Any]:
    name = util.normalize_node_name(name)
    try:
        return hub_call("GET", f"/v1/nodes/{name}")["node"]
    except RuntimeError as exc:
        raise KeyError(name) from exc


def clip_text(text: str) -> str:
    if len(text) > 3900:
        return text[:3890] + "\n…"
    return text


def _btn(text: str, data: str) -> dict[str, str]:
    if len(data.encode("utf-8")) > 64:
        raise ValueError(f"callback_data too long: {data}")
    return {"text": text, "callback_data": data}


def lang_row() -> list[dict[str, str]]:
    return [_btn(i18n.t("btn.lang_zh"), "lang:zh"), _btn(i18n.t("btn.lang_en"), "lang:en")]


def _markup(rows: list[list[dict[str, str]]]) -> dict[str, Any]:
    return {"inline_keyboard": rows}


def _node_mark(row: dict[str, Any]) -> str:
    if not row.get("enabled", True):
        return "○"
    if row.get("online"):
        return "●"
    return "○"


def _node_button_label(row: dict[str, Any]) -> str:
    extra = i18n.t("btn.disabled") if not row.get("enabled", True) else ""
    return f"{_node_mark(row)} {row['name']}{extra}"


def home_keyboard(rows: Optional[list[dict[str, Any]]] = None) -> dict[str, Any]:
    rows = rows if rows is not None else nodes(True)
    keyboard: list[list[dict[str, str]]] = []
    for row in rows:
        keyboard.append([_btn(_node_button_label(row), f"go:{row['name']}")])
    keyboard.append([_btn(i18n.t("btn.refresh"), "home")])
    keyboard.append(lang_row())
    return _markup(keyboard)


def help_keyboard() -> dict[str, Any]:
    return _markup(
        [
            [_btn(i18n.t("btn.overview"), "home"), _btn(i18n.t("btn.nodes"), "nodes")],
            lang_row(),
        ]
    )


def pick_keyboard(action: str, rows: Optional[list[dict[str, Any]]] = None) -> dict[str, Any]:
    rows = rows if rows is not None else nodes(False)
    keyboard: list[list[dict[str, str]]] = []
    for row in rows:
        if not row.get("enabled", True):
            continue
        keyboard.append([_btn(_node_button_label(row), f"{action}:{row['name']}")])
    if action.startswith("m:") or action in {"bw", "rtt"}:
        keyboard.append([_btn(i18n.t("btn.all"), f"{action}:all")])
    keyboard.append([_btn(i18n.t("btn.back"), "home")])
    return _markup(keyboard)


def node_keyboard(name: str, row: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    name = util.normalize_node_name(name)
    if row is None:
        try:
            row = node_named(name)
        except Exception:
            row = {}
    rows: list[list[dict[str, str]]] = [
        [_btn(i18n.t("btn.today"), f"m:today:{name}"), _btn(i18n.t("btn.cpu"), f"m:cpu:{name}"), _btn(i18n.t("btn.mem"), f"m:mem:{name}")],
        [_btn(i18n.t("btn.disk"), f"m:disk:{name}"), _btn(i18n.t("btn.net"), f"m:net:{name}")],
    ]
    svc_btns = [
        _btn(str(spec.get("name") or "svc"), f"s:{name}:{spec.get('name')}")
        for spec in (row.get("svc") or [])
        if spec.get("name")
    ]
    for i in range(0, len(svc_btns), 3):
        rows.append(svc_btns[i : i + 3])
    rows.append([
        _btn(i18n.t("btn.uptime"), f"m:uptime:{name}"),
        _btn(i18n.t("btn.speedtest"), f"bw:{name}"),
        _btn(i18n.t("btn.rtt"), f"rtt:{name}"),
    ])
    rows.append([_btn(i18n.t("security.button"), "security:" + name)])
    rows.append([_btn(i18n.t("btn.back"), "home"), _btn(i18n.t("btn.refresh"), f"go:{name}")])
    return _markup(rows)


def as_reply(value: Any) -> Reply:
    if isinstance(value, Reply):
        return value
    return Reply(str(value) if value is not None else "")


def default_target(args: list[str], rows: Optional[list[dict[str, Any]]] = None) -> str:
    if args and args[0].lower() != "all":
        return util.normalize_node_name(args[0])
    rows = rows if rows is not None else nodes(False)
    enabled = [row["name"] for row in rows if row.get("enabled", True)]
    if len(enabled) == 1:
        return enabled[0]
    raise ValueError("PICK")


def parse_message(text: str) -> tuple[str, list[str], dict[str, str]]:
    raw = (text or "").strip()
    if not raw:
        return "", [], {}
    bits = raw.split()
    first = re.sub(r"@\w+$", "", bits[0])
    key = first.lower() if first.startswith("/") else first
    cmd = ALIASES.get(first.lower() if first.startswith("/") else first, ALIASES.get(key, ""))
    if cmd == "lang_en":
        return "lang", ["en"], {}
    if cmd == "lang_zh":
        return "lang", ["zh"], {}
    args: list[str] = []
    flags: dict[str, str] = {}
    for tok in bits[1:]:
        if "=" in tok[1:]:
            name, value = tok.split("=", 1)
            flags[name.lower()] = value
        else:
            args.append(tok)
    return cmd, args, flags


def parse_callback(data: str) -> tuple[str, list[str]]:
    raw = (data or "").strip()
    if raw in {"home", "all"}:
        return "home", []
    if raw in {"nodes", "help"}:
        return raw, []
    if raw.startswith("security:"):
        parts = raw.split(":")
        if len(parts) in {2, 3} and (parts[1] == "all" or util.valid_node_name(parts[1])):
            if len(parts) == 2:
                return "security", [parts[1]]
            if parts[2].isdigit() and int(parts[2]) in security_formatters.WINDOWS:
                return "security", [parts[1], security_formatters.WINDOWS[int(parts[2])]]
        return "", []
    if raw.startswith("sd:"):
        target = raw.split(":", 1)[1]
        if target == "all" or util.valid_node_name(target):
            return "security_diagnostics", [target]
        return "", []
    if raw.startswith("se:"):
        parts = raw.split(":", 2)
        if (
            len(parts) == 3 and util.valid_node_name(parts[1])
            and re.fullmatch("[a-f0-9]{16,64}", parts[2])
        ):
            return "security_event", parts[1:]
        return "", []
    if raw.startswith("go:"):
        return "go", [raw.split(":", 1)[1]]
    if raw.startswith("bw:"):
        return "bw", [raw.split(":", 1)[1]]
    if raw.startswith("rtt:"):
        return "rtt", [raw.split(":", 1)[1]]
    if raw.startswith("lang:"):
        return "lang", [raw.split(":", 1)[1]]
    if raw.startswith("s:"):
        parts = raw.split(":")
        if len(parts) >= 3:
            return "svcview", [parts[1], parts[2]]
    if raw.startswith("m:"):
        parts = raw.split(":")
        if len(parts) >= 3 and parts[1] in METRIC_KINDS:
            return "metric", [parts[1], parts[2]]
    return "", []


def telegram_ok_to_ignore(exc: Exception) -> bool:
    text = str(exc).lower()
    return "message is not modified" in text


def _with_stamp(text: str) -> str:
    ts = datetime.now().astimezone().strftime("%H:%M:%S %Z")
    return text.rstrip() + f"\n\n<i>{ts}</i>"


def loading_text(data: str) -> str:
    cmd, args = parse_callback(data)
    if cmd in {"bw", "rtt"}:
        target = args[0] if args else ""
        all_key = "loading.speed_all" if cmd == "bw" else "loading.rtt_all"
        one_key = "loading.speed_one" if cmd == "bw" else "loading.rtt_one"
        if target == "all":
            return i18n.t(all_key)
        name = report.h(util.normalize_node_name(target) if target else i18n.t("node.placeholder"))
        return i18n.t(one_key, name=name)
    if cmd == "metric" and args[:1] == ["net"]:
        target = args[1] if len(args) > 1 else ""
        if target == "all":
            return i18n.t("loading.nic_all")
        name = report.h(util.normalize_node_name(target) if target else i18n.t("node.placeholder"))
        return i18n.t("loading.nic_one", name=name)
    if cmd == "metric" and args:
        label = kind_label(args[0])
        target = args[1] if len(args) > 1 else ""
        extra = i18n.t("loading.metric_extra", name=report.h(target)) if target and target != "all" else ""
        return i18n.t("loading.metric", label=report.h(label), extra=extra)
    if cmd == "svcview":
        label = report.h(args[1]) if len(args) > 1 else "svc"
        extra = i18n.t("loading.metric_extra", name=report.h(args[0])) if args else ""
        return i18n.t("loading.metric", label=label, extra=extra)
    labels = {
        "home": i18n.t("loading.home"),
        "nodes": i18n.t("loading.nodes"),
        "help": i18n.t("loading.help"),
        "go": i18n.t("loading.go"),
        "lang": i18n.t("loading.generic"),
    }
    return i18n.t("loading.prefix", text=labels.get(cmd, i18n.t("loading.generic")))


def send_reply(
    token: str,
    chat_id: str,
    reply: Reply,
    edit_message_id: Optional[int] = None,
) -> str:
    """Send or edit. Returns 'edited', 'sent', 'unchanged', or 'failed'."""
    text = clip_text(_with_stamp(reply.text or i18n.t("empty")))
    payload: dict[str, Any] = {
        "chat_id": chat_id,
        "text": text,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }
    if reply.markup is not None:
        payload["reply_markup"] = reply.markup
    if edit_message_id:
        edit_payload = dict(payload)
        edit_payload["message_id"] = int(edit_message_id)
        try:
            report.telegram_call(token, "editMessageText", edit_payload, timeout=15)
            return "edited"
        except RuntimeError as exc:
            if telegram_ok_to_ignore(exc):
                return "unchanged"
            print(f"editMessageText failed: {exc}", flush=True)
    try:
        report.telegram_call(token, "sendMessage", payload, timeout=15)
        return "sent"
    except Exception as exc:
        print(f"sendMessage failed: {exc}", flush=True)
        try:
            plain = dict(payload)
            plain.pop("parse_mode", None)
            report.telegram_call(token, "sendMessage", plain, timeout=15)
            return "sent"
        except Exception as exc2:
            print(f"sendMessage plain failed: {exc2}", flush=True)
            return "failed"


def answer_callback(token: str, callback_id: str, text: str = "") -> None:
    if not callback_id:
        return
    payload: dict[str, Any] = {"callback_query_id": callback_id, "cache_time": 0}
    if text:
        payload["text"] = text[:180]
    try:
        report.telegram_call(token, "answerCallbackQuery", payload, timeout=10)
    except Exception as exc:
        print(f"answerCallbackQuery: {exc}", flush=True)


def allowed_chat(obj: dict[str, Any], chat_id: str) -> bool:
    want = str(chat_id).strip()
    chat = str(((obj.get("chat") or {}).get("id")) or "")
    if chat and chat == want:
        return True
    sender = str(((obj.get("from") or {}).get("id")) or "")
    return bool(sender) and sender == want


def view_home() -> Reply:
    rows = nodes(False)
    return Reply(formatters.fleet_overview(rows), home_keyboard(rows))


def view_nodes() -> Reply:
    rows = nodes(True)
    return Reply(formatters.fleet_overview(rows, title=i18n.t("fleet.coverage_title")), home_keyboard(rows))


def view_help() -> Reply:
    return Reply(i18n.t("help.body"), help_keyboard())


def view_go(name: str) -> Reply:
    name = util.normalize_node_name(name)
    row = node_named(name)
    return Reply(formatters.node_detail(row), node_keyboard(name, row))


def view_metric(kind: str, target: str) -> Reply:
    if kind == "net":
        if target == "all":
            return cmd_nic(["all"], {})
        return cmd_nic([util.normalize_node_name(target)], {})
    rows = nodes(False)
    if target == "all":
        chunks = [formatters.metric_block(row, kind) for row in rows]
        text = "\n\n".join(chunks) if chunks else i18n.t("no_online_nodes")
        return Reply(text, home_keyboard(rows))
    name = util.normalize_node_name(target)
    if kind == "traffic":
        return view_go(name)
    row = node_named(name)
    return Reply(formatters.metric_block(row, kind), node_keyboard(name, row))


def view_pick(kind_or_bw: str) -> Reply:
    rows = nodes(False)
    enabled = [row for row in rows if row.get("enabled", True)]
    if not enabled:
        return Reply(i18n.t("no_nodes"), home_keyboard(rows))
    if len(enabled) == 1:
        name = enabled[0]["name"]
        if kind_or_bw == "bw":
            return cmd_bw([name], {})
        if kind_or_bw == "rtt":
            return cmd_rtt([name], {})
        if kind_or_bw in {"go", "traffic"}:
            return view_go(name)
        return view_metric(kind_or_bw, name)
    if kind_or_bw == "bw":
        return Reply(i18n.t("pick.speed"), pick_keyboard("bw", enabled))
    if kind_or_bw == "rtt":
        return Reply(i18n.t("pick.rtt"), pick_keyboard("rtt", enabled))
    if kind_or_bw in {"go", "traffic"}:
        return Reply(i18n.t("pick.node"), pick_keyboard("go", enabled))
    label = kind_label(kind_or_bw)
    return Reply(i18n.t("pick.metric", label=label), pick_keyboard(f"m:{kind_or_bw}", enabled))


def cmd_help(_: list[str], __: dict[str, str]) -> Reply:
    return view_help()


def cmd_all(_: list[str], __: dict[str, str]) -> Reply:
    return view_home()


def cmd_nodes(_: list[str], __: dict[str, str]) -> Reply:
    return view_nodes()


def cmd_go(args: list[str], _: dict[str, str]) -> Reply:
    try:
        name = default_target(args)
    except ValueError:
        return view_pick("go")
    return view_go(name)


def _one_or_all(args: list[str], kind: str) -> Reply:
    if args and args[0].lower() == "all":
        return view_metric(kind, "all")
    try:
        name = default_target(args)
    except ValueError:
        return view_pick(kind)
    return view_metric(kind, name)


def cmd_traffic(args: list[str], flags: dict[str, str]) -> Reply:
    if args and args[0].lower() == "all":
        return cmd_all(args, flags)
    return cmd_go(args, flags)


def cmd_cpu(args: list[str], _: dict[str, str]) -> Reply:
    return _one_or_all(args, "cpu")


def cmd_mem(args: list[str], _: dict[str, str]) -> Reply:
    return _one_or_all(args, "mem")


def cmd_disk(args: list[str], _: dict[str, str]) -> Reply:
    return _one_or_all(args, "disk")


def cmd_net(args: list[str], _: dict[str, str]) -> Reply:
    return _one_or_all(args, "net")


def cmd_today(args: list[str], _: dict[str, str]) -> Reply:
    return _one_or_all(args, "today")


def cmd_xray(args: list[str], _: dict[str, str]) -> Reply:
    return _one_or_all(args, "xray")


def cmd_uptime(args: list[str], _: dict[str, str]) -> Reply:
    return _one_or_all(args, "uptime")


def _format_job_result(name: str, job_type: str, data: dict[str, Any]) -> str:
    if job_type == "nic":
        row: dict[str, Any] = {}
        try:
            row = node_named(name)
        except KeyError:
            pass
        return formatters.nic_result(name, data, row)
    if job_type == "rtt":
        return formatters.rtt_result(name, data)
    return formatters.bw_result(name, data)


def _job_label(job_type: str) -> str:
    return i18n.t({"nic": "job.nic", "bw": "job.speed", "rtt": "job.rtt"}.get(job_type, "job.speed"))


def _await_job(name: str, job_id: str, job_type: str) -> str:
    label = _job_label(job_type)
    try:
        job = hub_call("GET", f"/v1/jobs/{job_id}?wait=1", timeout=55).get("job") or {}
    except Exception as exc:
        return i18n.t("job.fail", name=report.h(name), label=label, err=report.h(exc))
    status = str(job.get("status") or "unknown")
    if status != "ok":
        err = str(job.get("error") or status)
        if status in {"timeout", "queued", "running"} or err == "timeout":
            return i18n.t("job.timeout", name=report.h(name), label=label)
        return i18n.t("job.fail", name=report.h(name), label=label, err=report.h(err))
    return _format_job_result(name, job_type, job.get("result") or {})


def _run_job(name: str, job_type: str, params: dict[str, Any]) -> str:
    label = _job_label(job_type)
    try:
        created = hub_call(
            "POST",
            "/v1/jobs",
            {"node": name, "type": job_type, "params": params},
        )
    except Exception as exc:
        return i18n.t("job.submit_fail", name=report.h(name), label=label, err=report.h(exc))
    job_id = created.get("id")
    if not job_id:
        return i18n.t("job.no_id", name=report.h(name), label=label)
    return _await_job(name, str(job_id), job_type)


def _run_jobs_all(job_type: str, params: dict[str, Any]) -> Reply:
    label = _job_label(job_type)
    rows = [row for row in nodes(False) if row.get("enabled", True)]
    if not rows:
        return Reply(i18n.t("no_nodes"), home_keyboard([]))
    started: list[tuple[str, str]] = []
    chunks: list[str] = []
    for row in rows:
        try:
            created = hub_call(
                "POST",
                "/v1/jobs",
                {"node": row["name"], "type": job_type, "params": params},
            )
            job_id = created.get("id")
            if not job_id:
                chunks.append(i18n.t("job.no_id", name=report.h(row["name"]), label=label))
                continue
            started.append((row["name"], str(job_id)))
        except Exception as exc:
            chunks.append(
                i18n.t("job.submit_fail", name=report.h(row["name"]), label=label, err=report.h(exc))
            )
    chunks.extend(_await_job(name, job_id, job_type) for name, job_id in started)
    text = "\n\n".join(chunks) if chunks else i18n.t("job.none", label=label)
    return Reply(text, home_keyboard(rows))


def cmd_bw(args: list[str], _: dict[str, str]) -> Reply:
    seconds = 3.0
    rest = list(args)
    if rest and re.fullmatch(r"\d+(?:\.\d+)?", rest[-1]):
        seconds = float(rest.pop())
    seconds = max(1.0, min(15.0, seconds))
    if rest and rest[0].lower() == "all":
        return _run_jobs_all("bw", {"seconds": seconds})
    try:
        name = default_target(rest)
    except ValueError:
        return view_pick("bw")
    return Reply(_run_job(name, "bw", {"seconds": seconds}), node_keyboard(name))


def cmd_nic(args: list[str], _: dict[str, str]) -> Reply:
    seconds = 3.0
    rest = list(args)
    if rest and re.fullmatch(r"\d+(?:\.\d+)?", rest[-1]):
        seconds = float(rest.pop())
    seconds = max(1.0, min(15.0, seconds))
    if rest and rest[0].lower() == "all":
        return _run_jobs_all("nic", {"seconds": seconds})
    try:
        name = default_target(rest)
    except ValueError:
        return view_pick("net")
    return Reply(_run_job(name, "nic", {"seconds": seconds}), node_keyboard(name))


def cmd_rtt(args: list[str], _: dict[str, str]) -> Reply:
    if args and args[0].lower() == "all":
        return _run_jobs_all("rtt", {})
    try:
        name = default_target(args)
    except ValueError:
        return view_pick("rtt")
    return Reply(_run_job(name, "rtt", {}), node_keyboard(name))


def cmd_add(args: list[str], flags: dict[str, str]) -> Reply:
    if not args:
        return Reply(i18n.t("usage.add"), help_keyboard())
    name = args[0]
    cap_text = flags.get("cap", "unlimited")
    cap = util.parse_cap(cap_text)
    reset_raw = flags.get("reset") or flags.get("reset_day") or ""
    reset_set = bool(str(reset_raw).strip())
    if reset_set:
        reset_day, reset_time = util.parse_reset(str(reset_raw))
    else:
        reset_day, reset_time = 1, "00:00:00"
    mode_raw = flags.get("bill") or flags.get("mode") or flags.get("billing") or flags.get("billing_mode") or "both"
    billing_mode = util.parse_billing_mode(str(mode_raw))
    iface = flags.get("iface") or "eth0"
    hub_call(
        "POST",
        "/v1/nodes",
        {
            "action": "add",
            "name": name,
            "cap_bytes": cap,
            "reset_day": reset_day,
            "reset_time": reset_time,
            "reset_set": reset_set,
            "billing_mode": billing_mode,
            "iface": iface,
        },
    )
    return Reply(
        formatters.add_help(
            util.normalize_node_name(name),
            public_hub(),
            util.format_cap(cap),
            reset_day,
            reset_time,
            billing_mode,
        ),
        home_keyboard(),
    )


def cmd_cap(args: list[str], flags: dict[str, str]) -> Reply:
    if len(args) < 2:
        return Reply(i18n.t("usage.cap"), help_keyboard())
    cap = util.parse_cap(args[1])
    mode_raw = args[2] if len(args) >= 3 else (flags.get("bill") or flags.get("mode") or flags.get("billing") or flags.get("billing_mode"))
    payload: dict[str, Any] = {"action": "cap", "name": args[0], "cap_bytes": cap}
    mode = util.parse_billing_mode(str(mode_raw)) if mode_raw is not None else None
    if mode is not None:
        payload["billing_mode"] = mode
    hub_call("POST", "/v1/nodes", payload)
    name = util.normalize_node_name(args[0])
    if mode is not None:
        return Reply(
            i18n.t("cap.changed_mode", name=report.h(name), cap=report.h(util.format_cap(cap)), mode=report.h(util.format_billing_mode(mode))),
            node_keyboard(name),
        )
    return Reply(i18n.t("cap.changed", name=report.h(name), cap=report.h(util.format_cap(cap))), node_keyboard(name))


def _parse_spike_arg(raw: str) -> Optional[int]:
    val = (raw or "").strip().lower()
    if val in {"off", "none", "disable", "disabled", "0", "0g", "0m", "-"}:
        return None
    return util.parse_cap(raw)


def cmd_spike(args: list[str], flags: dict[str, str]) -> Reply:
    if not args:
        rows = nodes(True)
        lines = [i18n.t("spike.list_title")]
        for r in rows:
            s10, s60 = r.get("spike_10m_bytes"), r.get("spike_60m_bytes")
            if not s10 and not s60:
                lines.append(f"• <code>{report.h(r['name'])}</code>: {i18n.t('spike.off')}")
            else:
                p10 = util.format_cap(s10) if s10 else i18n.t("spike.off")
                p60 = util.format_cap(s60) if s60 else i18n.t("spike.off")
                u10 = report.fmt_bytes(int(r.get("win_10m_used") or 0)) if r.get("win_10m_used") is not None else "--"
                u60 = report.fmt_bytes(int(r.get("win_60m_used") or 0)) if r.get("win_60m_used") is not None else "--"
                lines.append(
                    f"• <code>{report.h(r['name'])}</code>: 10m {u10}/{report.h(p10)} · 1h {u60}/{report.h(p60)}"
                )
        lines.append("")
        lines.append(i18n.t("usage.spike"))
        return Reply("\n".join(lines), help_keyboard())
    if len(args) < 2:
        return Reply(i18n.t("usage.spike"), help_keyboard())
    name = util.normalize_node_name(args[0])
    if len(args) == 2 and args[1].strip().lower() in {"off", "none", "disable", "disabled", "0"}:
        l10, l60 = None, None
    elif len(args) >= 3:
        l10 = _parse_spike_arg(args[1])
        l60 = _parse_spike_arg(args[2])
    else:
        return Reply(i18n.t("usage.spike"), help_keyboard())
    hub_call("POST", "/v1/nodes", {
        "action": "spike",
        "name": name,
        "spike_10m_bytes": l10,
        "spike_60m_bytes": l60,
    })
    if l10 is None and l60 is None:
        return Reply(i18n.t("spike.disabled", name=report.h(name)), node_keyboard(name))
    p10 = util.format_cap(l10) if l10 else i18n.t("spike.off")
    p60 = util.format_cap(l60) if l60 else i18n.t("spike.off")
    return Reply(
        i18n.t("spike.changed", name=report.h(name), m10=report.h(p10), m60=report.h(p60)),
        node_keyboard(name),
    )


def cmd_bill(args: list[str], flags: dict[str, str]) -> Reply:
    if len(args) < 2:
        return Reply(i18n.t("usage.bill"), help_keyboard())
    mode = util.parse_billing_mode(args[1])
    hub_call("POST", "/v1/nodes", {"action": "billing_mode", "name": args[0], "billing_mode": mode})
    name = util.normalize_node_name(args[0])
    return Reply(
        i18n.t("billing.changed", name=report.h(name), mode=report.h(util.format_billing_mode(mode))),
        node_keyboard(name),
    )


def cmd_reset(args: list[str], flags: dict[str, str]) -> Reply:
    if len(args) < 2:
        return Reply(i18n.t("usage.reset"), help_keyboard())
    reset_day, reset_time = util.parse_reset(args[1])
    hub_call(
        "POST",
        "/v1/nodes",
        {
            "action": "reset",
            "name": args[0],
            "reset_day": reset_day,
            "reset_time": reset_time,
        },
    )
    name = util.normalize_node_name(args[0])
    return Reply(
        i18n.t(
            "reset.changed",
            name=report.h(name),
            reset=report.h(util.format_reset(reset_day, reset_time)),
        ),
        node_keyboard(name),
    )


def cmd_kick(args: list[str], _: dict[str, str]) -> Reply:
    if not args:
        return Reply(i18n.t("usage.kick"), help_keyboard())
    hub_call("POST", "/v1/nodes", {"action": "kick", "name": args[0]})
    return Reply(
        i18n.t("kicked", name=report.h(util.normalize_node_name(args[0]))),
        home_keyboard(),
    )


def cmd_on(args: list[str], _: dict[str, str]) -> Reply:
    if not args:
        return Reply(i18n.t("usage.on"), help_keyboard())
    hub_call("POST", "/v1/nodes", {"action": "enable", "name": args[0]})
    name = util.normalize_node_name(args[0])
    return Reply(i18n.t("enabled", name=report.h(name)), node_keyboard(name))


def cmd_off(args: list[str], _: dict[str, str]) -> Reply:
    if not args:
        return Reply(i18n.t("usage.off"), help_keyboard())
    hub_call("POST", "/v1/nodes", {"action": "disable", "name": args[0]})
    name = util.normalize_node_name(args[0])
    return Reply(
        i18n.t("disabled", name=report.h(name)),
        home_keyboard(),
    )



def view_svc(name: str, svc_name: str) -> Reply:
    row = node_named(name)
    return Reply(formatters.svc_block(row, svc_name), node_keyboard(name, row))


def cmd_svc(args: list[str], flags: dict[str, str]) -> Reply:
    if not args:
        return Reply(i18n.t("usage.svc"), help_keyboard())
    node = util.normalize_node_name(args[0])
    rest = args[1:]
    if rest and rest[0].lower() in {"off", "clear", "none"} and len(rest) == 1:
        hub_call("POST", "/v1/nodes", {"action": "svc", "name": node, "clear": True})
        return Reply(i18n.t("svc.cleared", name=report.h(node)), node_keyboard(node))
    if not rest:
        row = node_named(node)
        specs = row.get("svc") or []
        if not specs:
            return Reply(i18n.t("svc.not_configured", name=report.h(node)), node_keyboard(node, row))
        lines = [formatters.svc_block(row, str(spec.get("name"))) for spec in specs if spec.get("name")]
        return Reply("\n\n".join(lines), node_keyboard(node, row))
    svc_name = rest[0]
    if len(rest) >= 2 and rest[1].lower() in {"off", "clear", "none"}:
        hub_call(
            "POST",
            "/v1/nodes",
            {"action": "svc", "name": node, "svc_name": svc_name, "clear": True},
        )
        return Reply(i18n.t("svc.removed", name=report.h(node), svc=report.h(svc_name)), node_keyboard(node))
    ports_text = flags.get("ports") or ",".join(rest[1:])
    proc = flags.get("proc") or svc_name
    ports = util.parse_ports(ports_text)
    hub_call(
        "POST",
        "/v1/nodes",
        {
            "action": "svc",
            "name": node,
            "svc_name": svc_name,
            "ports": ports,
            "proc": proc,
        },
    )
    row = node_named(node)
    return Reply(
        i18n.t(
            "svc.saved",
            name=report.h(node),
            svc=report.h(util.parse_svc_name(svc_name)),
            ports=",".join(str(p) for p in ports),
        )
        + "\n\n"
        + formatters.svc_block(row, util.parse_svc_name(svc_name)),
        node_keyboard(node, row),
    )


def cmd_lang(args: list[str], _: dict[str, str]) -> Reply:
    code = (args[0] if args else "").strip().lower()
    i18n.set_lang(code)
    try:
        register_bot(util.env("TELEGRAM_BOT_TOKEN"))
    except Exception:
        pass
    rows = nodes(False)
    return Reply(formatters.fleet_overview(rows), home_keyboard(rows))


def cmd_security(args: list[str], flags: dict[str, str]) -> Reply:
    choices = {value: key for key, value in security_formatters.WINDOWS.items()}
    values = list(args)
    target = "all"
    if values and values[0].lower() not in choices:
        target = util.normalize_node_name(values.pop(0))
    window = values[0].lower() if values else flags.get("window", "24h").lower()
    if window not in choices or len(values) > 1:
        raise ValueError(i18n.t("security.bad_window"))
    hours = choices[window]
    rows = nodes(True) if target == "all" else [node_named(target)]
    finish = time.time()
    query = urlencode({"node": target if target != "all" else "", "start": finish-hours*3600, "end": finish})
    risk = hub_call("GET", "/v1/security/overview?" + query)["report"]
    keyboard = [[
        _btn(("✓ " if value == hours else "") + i18n.t("security.window."+str(value)), "security:"+target+":"+str(value))
        for value in security_formatters.WINDOWS
    ]]
    keyboard += [
        [_btn(i18n.t("security.button") + " · " + row["name"], "security:" + row["name"])]
        for row in rows
    ] if target == "all" else []
    for event in risk["events"][:3]:
        keyboard.append([_btn(
            ("🔴 " if event["severity"] == "high" else "🟠 ") + event["node"] + " · " + security_formatters.moment(event["last_seen"]),
            "se:" + event["node"] + ":" + event["event_id"][:16],
        )])
    keyboard.append([
        _btn(i18n.t("security.diagnostics"), "sd:"+target),
        _btn(i18n.t("btn.refresh"), "security:"+target+":"+str(hours)),
    ])
    keyboard.append([_btn(i18n.t("btn.back"), "home")])
    return Reply(security_formatters.overview(rows, risk), _markup(keyboard))


def view_security_diagnostics(target: str) -> Reply:
    rows = nodes(True) if target == "all" else [node_named(target)]
    return Reply(security_formatters.diagnostics(rows), _markup([
        [_btn(i18n.t("security.recent"), "security:"+target)],
        [_btn(i18n.t("btn.refresh"), "sd:"+target)],
    ]))


def view_security_event(node: str, identity: str) -> Reply:
    query = urlencode({"node": node, "id": identity})
    event = hub_call("GET", "/v1/security/events?" + query)["events"]
    if not event:
        raise KeyError(identity)
    return Reply(
        security_formatters.notification(node, event),
        security_formatters.markup(node, event["event_id"]),
    )


HANDLERS = {
    "help": cmd_help,
    "lang": cmd_lang,
    "all": cmd_all,
    "nodes": cmd_nodes,
    "go": cmd_go,
    "traffic": cmd_traffic,
    "today": cmd_today,
    "cpu": cmd_cpu,
    "mem": cmd_mem,
    "disk": cmd_disk,
    "net": cmd_net,
    "bw": cmd_bw,
    "rtt": cmd_rtt,
    "xray": cmd_xray,
    "svc": cmd_svc,
    "security": cmd_security,
    "uptime": cmd_uptime,
    "add": cmd_add,
    "cap": cmd_cap,
    "spike": cmd_spike,
    "bill": cmd_bill,
    "reset": cmd_reset,
    "kick": cmd_kick,
    "on": cmd_on,
    "off": cmd_off,
}


def handle(text: str) -> Reply:
    cmd, args, flags = parse_message(text)
    if not cmd:
        stripped = text.strip()
        rows = nodes(True)
        names = {row["name"]: row for row in rows}
        key = util.normalize_node_name(stripped)
        if key in names:
            return view_go(key)
        if stripped.startswith("/") or (stripped and " " not in stripped and len(stripped) <= 16):
            return Reply(i18n.t("unknown.command"), help_keyboard())
        return Reply("")
    return as_reply(HANDLERS[cmd](args, flags))


def handle_callback(data: str) -> Reply:
    cmd, args = parse_callback(data)
    if cmd == "security":
        return cmd_security(args, {})
    if cmd == "security_event":
        return view_security_event(args[0], args[1])
    if cmd == "security_diagnostics":
        return view_security_diagnostics(args[0])
    if cmd == "home":
        return view_home()
    if cmd == "nodes":
        return view_nodes()
    if cmd == "help":
        return view_help()
    if cmd == "go":
        if not args or not args[0]:
            return view_pick("go")
        return view_go(args[0])
    if cmd == "metric":
        kind, target = args[0], args[1]
        if target == "all":
            return view_metric(kind, "all")
        if not util.valid_node_name(util.normalize_node_name(target)):
            raise KeyError(target)
        return view_metric(kind, target)
    if cmd == "lang":
        return cmd_lang(args, {})
    if cmd == "svcview":
        if len(args) < 2:
            return Reply(i18n.t("unknown.button"), help_keyboard())
        return view_svc(args[0], args[1])
    if cmd in {"bw", "rtt"}:
        target = args[0] if args else ""
        if not target:
            return view_pick(cmd)
        if target == "all":
            return HANDLERS[cmd](["all"], {})
        if not util.valid_node_name(util.normalize_node_name(target)):
            raise KeyError(target)
        return HANDLERS[cmd]([target], {})
    return Reply(i18n.t("unknown.button"), help_keyboard())


def register_bot(token: str) -> None:
    report.telegram_call(token, "deleteWebhook", {"drop_pending_updates": False}, timeout=15)
    for code in i18n.LANGS:
        cmds = [{"command": key, "description": i18n.t_lang(code, f"cmd.{key}")} for key in COMMAND_KEYS]
        report.telegram_call(
            token, "setMyCommands", {"commands": cmds, "language_code": code}, timeout=15
        )
    report.telegram_call(token, "setMyCommands", {"commands": bot_commands()}, timeout=15)


def load_offset() -> int:
    path = util.state_dir() / "telegram.offset"
    if not path.is_file():
        return 0
    try:
        return int(path.read_text(encoding="utf-8").strip() or "0")
    except ValueError:
        return 0


def save_offset(value: int) -> None:
    path = util.state_dir() / "telegram.offset"
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".offset.tmp")
    tmp.write_text(str(value) + "\n", encoding="utf-8")
    tmp.replace(path)


def skip_backlog(token: str) -> int:
    latest = 0
    while True:
        payload: dict[str, Any] = {"timeout": 0, "limit": 100, "allowed_updates": ALLOWED_UPDATES}
        if latest:
            payload["offset"] = latest
        body = report.telegram_call(token, "getUpdates", payload, timeout=15)
        results = body.get("result") or []
        if not results:
            return latest
        latest = int(results[-1]["update_id"]) + 1


def poll(token: str, offset: int) -> tuple[int, list[dict[str, Any]]]:
    payload: dict[str, Any] = {"timeout": 50, "limit": 20, "allowed_updates": ALLOWED_UPDATES}
    if offset:
        payload["offset"] = offset
    try:
        body = report.telegram_call(token, "getUpdates", payload, timeout=60)
    except Exception as exc:
        print(f"poll retry: {exc}", flush=True)
        time.sleep(2)
        return offset, []
    results = body.get("result") or []
    next_offset = offset
    if results:
        next_offset = int(results[-1]["update_id"]) + 1
    return next_offset, results


def _dispatch(text: str) -> Reply:
    try:
        return handle(text)
    except KeyError:
        return Reply(i18n.t("unknown.node"), home_keyboard())
    except ValueError as exc:
        if str(exc) == "PICK":
            return view_pick("go")
        return Reply(str(exc), help_keyboard())
    except Exception:
        traceback.print_exc()
        return Reply(i18n.t("query.fail"), help_keyboard())


def _dispatch_callback(data: str) -> Reply:
    try:
        return handle_callback(data)
    except KeyError:
        return Reply(i18n.t("unknown.node"), home_keyboard())
    except ValueError as exc:
        return Reply(str(exc), help_keyboard())
    except Exception:
        traceback.print_exc()
        return Reply(i18n.t("query.fail"), help_keyboard())



_slow_q: "queue.Queue[tuple]" = queue.Queue(maxsize=8)
_screen_lock = threading.Lock()
_screen = {"msg": None, "gen": 0}


def _note_screen(msg_id: Optional[int]) -> int:
    with _screen_lock:
        _screen["msg"] = msg_id
        _screen["gen"] += 1
        return int(_screen["gen"])


def _screen_is(msg_id: Optional[int], gen: int) -> bool:
    with _screen_lock:
        return _screen["msg"] == msg_id and _screen["gen"] == gen


def _callback_is_slow(data: str) -> bool:
    cmd, args = parse_callback(data)
    if cmd in {"bw", "rtt"}:
        return True
    return cmd == "metric" and args[:1] == ["net"]


def _text_is_slow(text: str) -> bool:
    cmd, _args, _flags = parse_message(text)
    return cmd in {"bw", "net", "rtt"}


def _deliver(token: str, chat_id: str, reply: Reply, edit_id: Optional[int], gen: int) -> str:
    if edit_id and _screen_is(edit_id, gen):
        return send_reply(token, chat_id, reply, edit_message_id=edit_id)
    return send_reply(token, chat_id, reply)


def _slow_worker(token: str, chat_id: str) -> None:
    """Run NIC samples, speed tests, and latency probes off the poll thread.

    The button spinner stays up until the result is written and the callback
    is answered. Editing the message earlier makes Telegram clear that spinner.
    """
    while True:
        kind, data, edit_id, gen, qid = _slow_q.get()
        t0 = time.monotonic()
        reply = Reply(i18n.t("query.fail"), help_keyboard())
        try:
            if kind == "cb":
                reply = _dispatch_callback(str(data))
            else:
                reply = _dispatch(str(data))
            if not reply.text:
                reply = Reply(i18n.t("no_content"), help_keyboard())
            status = _deliver(token, chat_id, reply, edit_id if kind == "cb" else None, gen)
        except Exception:
            traceback.print_exc()
            status = "failed"
            try:
                status = _deliver(
                    token,
                    chat_id,
                    Reply(i18n.t("query.fail"), help_keyboard()),
                    edit_id if kind == "cb" else None,
                    gen,
                )
            except Exception:
                traceback.print_exc()
        print(f"slow {kind} {data} {time.monotonic()-t0:.1f}s {status}", flush=True)
        _slow_q.task_done()


def _start_slow_worker(token: str, chat_id: str) -> None:
    threading.Thread(
        target=_slow_worker,
        args=(token, chat_id),
        name="bot-slow",
        daemon=True,
    ).start()


def main() -> int:
    token = util.env("TELEGRAM_BOT_TOKEN")
    chat_id = util.env("TELEGRAM_CHAT_ID")
    register_bot(token)
    offset = load_offset()
    if offset <= 0:
        offset = skip_backlog(token)
        if offset:
            save_offset(offset)
    state_path = util.state_dir() / "state.json"
    state = util.load_json(state_path)
    if not state.get("fleet_hello_sent"):
        send_reply(token, chat_id, Reply(i18n.t("help.body") + "\n\n" + i18n.t("hello.fleet"), help_keyboard()))
        state["fleet_hello_sent"] = True
        util.save_json(state_path, state)
    print(f"traffic-bot fleet hub={hub_base()}", flush=True)
    _start_slow_worker(token, chat_id)
    while True:
        offset, updates = poll(token, offset)
        for update in updates:
            try:
                callback = update.get("callback_query")
                if callback:
                    message = callback.get("message") or {}
                    if not allowed_chat(message, chat_id) and not allowed_chat(callback, chat_id):
                        continue
                    qid = str(callback.get("id") or "")
                    data = str(callback.get("data") or "")
                    msg_id = message.get("message_id")
                    edit_id = int(msg_id) if msg_id else None
                    # Acknowledge before any edit. The handler is the same in
                    # every language; editing first makes Telegram drop the click.
                    answer_callback(token, qid, "")
                    gen = _note_screen(edit_id)
                    if _callback_is_slow(data):
                        send_reply(
                            token,
                            chat_id,
                            Reply(loading_text(data)),
                            edit_message_id=edit_id,
                        )
                        try:
                            _slow_q.put_nowait(("cb", data, edit_id, gen, ""))
                        except queue.Full:
                            send_reply(token, chat_id, Reply(i18n.t("job.busy")), edit_message_id=edit_id)
                        continue
                    t0 = time.monotonic()
                    try:
                        reply = _dispatch_callback(data)
                        t1 = time.monotonic()
                        shown = reply.text or i18n.t("no_content")
                        status = _deliver(
                            token,
                            chat_id,
                            reply if reply.text else Reply(shown, help_keyboard()),
                            edit_id,
                            gen,
                        )
                        print(f"cb {data} hub={t1-t0:.3f}s tg={time.monotonic()-t1:.3f}s {status}", flush=True)
                    except Exception:
                        traceback.print_exc()
                        try:
                            _deliver(
                                token,
                                chat_id,
                                Reply(i18n.t("query.fail"), help_keyboard()),
                                edit_id,
                                gen,
                            )
                        except Exception:
                            pass
                    continue
                message = update.get("message") or {}
                if not allowed_chat(message, chat_id):
                    continue
                body = message.get("text") or ""
                if _text_is_slow(body):
                    send_reply(token, chat_id, Reply(i18n.t("loading.generic")))
                    try:
                        _slow_q.put_nowait(("text", body, None, 0, ""))
                    except queue.Full:
                        send_reply(token, chat_id, Reply(i18n.t("job.busy")))
                    continue
                reply = _dispatch(body)
                if reply.text:
                    try:
                        send_reply(token, chat_id, reply)
                    except Exception:
                        traceback.print_exc()
            finally:
                offset = int(update["update_id"]) + 1
                save_offset(offset)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(0)
