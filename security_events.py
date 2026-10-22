"""Durable, bounded security-event ingestion independent of traffic accounting."""

from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import time
from datetime import datetime, timedelta, timezone
from contextlib import contextmanager
import util
import ip_enrichment

MAX_EVENT_BYTES = 16384
MAX_BATCH_BYTES = 65536
MAX_BATCH = 16
MAX_OUTBOX = 4096
PROVIDER = "xray_honeypot"
KINDS = {
    "reality_replay_differential_probe",
    "tls_clienthello_delayed_replay",
    "unclassified_first_flight",
    "non_tls_connection_burst",
    "tcp_syn_without_clienthello_burst",
    "distributed_syn_without_clienthello_burst",
    "tls_unexpected_sni",
    "tls_unexpected_sni_persistent_source",
    "reality_sni_unauthenticated",
    "client_connection_interference",
}
HOST_KINDS = {
    "ssh_success_unrecognized": "ssh_auth",
    "ssh_success_new_source": "ssh_auth",
    "ssh_auth_monitor_unavailable": "ssh_auth",
    "host_monitor_state_unavailable": "host_monitoring",
    "turn_allocation_new_source": "stun_turn",
    "stun_binding_surge": "stun_turn",
    "stun_reflection_suspected": "stun_turn",
    "turn_rejection_spike": "stun_turn",
}
KINDS.update(HOST_KINDS)
HOST_COUNTERS = {
    "binding_requests", "binding_responses", "reply_wire_bytes", "source_groups",
    "rejections", "quota_or_capacity_errors", "unresolved_challenges",
}
HOST_STATUS_COUNTERS = {
    "events", "suppressed_events", "write_failures", "state_evictions",
    "records", "accepted", "rejected_records", "trusted_accepted", "new_source_accepted",
    "unknown_credential", "read_failures", "cursor_gaps", "packets", "udp_packets",
    "binding_requests", "binding_responses", "binding_reply_bytes", "allocation_successes",
    "expected_allocations", "observed_unverified_allocations", "unrecognized_allocations",
    "challenges_401", "challenges_438", "successful_challenge_followups", "unresolved_challenges",
    "error_responses", "channel_data_packets", "opaque_packets", "malformed_messages",
    "truncated_or_fragmented", "source_capacity_drops", "tcp_reassembly_drops",
    "duplicate_control_responses", "tcp_streams",
}
HOST_STATUS_BOOLEANS = {"enabled", "available", "state_available", "cursor_present"}
SG = timezone(timedelta(hours=8), "Asia/Singapore")
EVIDENCE_FLAGS = (
    "response_differential_observed", "response_evidence_incomplete",
    "response_capture_gap_observed", "response_detail_retained",
    "response_detail_write_failed", "source_ips_truncated",
)
EVIDENCE_METRICS = (
    "response_observation_window_ms", "response_samples_omitted",
    "response_comparison_groups_omitted", "distinct_source_ips_observed",
    "window_connections", "window_sources", "sni_names_omitted", "windows_observed",
)
# Payload relayed to the REALITY target for unexpected names; larger bound than counts.
BYTE_METRICS = ("relayed_client_bytes", "relayed_server_bytes")
MAX_BYTES = 10**15
# Bounded label -> count summaries of connections that sent no payload.
COUNT_MAPS = ("connection_outcomes", "syn_fingerprints", "syn_ttl_values")
SNI_FIELDS = ("hellos", "sources", "tls13_hellos")
SNI_BYTE_FIELDS = ("client_bytes", "server_bytes")
SENSOR_LIMITS = {"max_tracked_flows", "max_replay_entries", "replay_window_seconds"}


def enabled():
    return util.env_opt("SECURITY_PROVIDER") == PROVIDER


def timestamp(text):
    if not isinstance(text, str) or len(text) > 64:
        raise ValueError("invalid event timestamp")
    # Go's old RFC3339Nano output has 1..9 fractional digits. Python 3.9
    # accepts only certain widths, so pad/truncate legacy fractions first.
    compatible = re.sub(
        r"\.(\d{1,9})(?=Z$|[+-]\d{2}:\d{2}$)",
        lambda match: "." + match.group(1)[:6].ljust(6, "0"),
        text,
    )
    parsed = datetime.fromisoformat(compatible.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("event timestamp requires timezone")
    return parsed.timestamp()


def host_evidence(value, kind):
    expected_module = HOST_KINDS.get(kind)
    strings = {"module": 32, "user": 128, "auth_method": 64, "key_fingerprint": 96,
               "reason": 160, "transport": 8}
    booleans = {"key_known", "source_known", "sources_truncated", "capture_incomplete"}
    if (not isinstance(value, dict) or value.get("module") != expected_module
            or not set(value).issubset({*strings, *booleans, "counters", "sustained_windows"})):
        raise ValueError("invalid host security evidence")
    result = {}
    for key, item in value.items():
        if key in strings:
            if (not isinstance(item, str) or len(item) > strings[key]
                    or any(ord(char) < 32 or ord(char) == 127 for char in item)):
                raise ValueError("invalid host evidence label")
        elif key in booleans:
            if type(item) is not bool:
                raise ValueError("invalid host evidence flag")
        elif key == "sustained_windows":
            if type(item) is not int or not 0 <= item <= 10**9:
                raise ValueError("invalid sustained window count")
        elif key == "counters":
            if (not isinstance(item, dict) or not set(item).issubset(HOST_COUNTERS)
                    or any(type(count) is not int or not 0 <= count <= MAX_BYTES for count in item.values())):
                raise ValueError("invalid host evidence counters")
        result[key] = item
    if result.get("key_fingerprint") and not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", result["key_fingerprint"]):
        raise ValueError("invalid SSH key fingerprint")
    if kind in {"ssh_success_unrecognized", "ssh_success_new_source"} and not all(result.get(key) for key in ["user", "auth_method"]):
        raise ValueError("missing SSH authentication metadata")
    return result


def host_status(value):
    if not isinstance(value, dict) or len(value) > 12:
        raise ValueError("invalid host module status")
    result = {}
    for key, item in value.items():
        if key in {"ssh_auth", "stun_turn"}:
            if not isinstance(item, dict) or len(item) > 40:
                raise ValueError("invalid host component status")
            result[key] = host_status_component(item)
        else:
            result.update(host_status_component({key: item}))
    return result


def host_status_component(value):
    result = {}
    for key, item in value.items():
        if key in HOST_STATUS_BOOLEANS and type(item) is bool:
            result[key] = item
        elif key in HOST_STATUS_COUNTERS and type(item) is int and 0 <= item <= MAX_BYTES:
            result[key] = item
        else:
            raise ValueError("invalid host component counter or flag")
    return result


def immediate_security_notification(event):
    if event.get("backfill"):
        return False
    if event["severity"] == "high":
        return True
    selected = {kind.strip() for kind in util.env_opt("SECURITY_NOTIFY_MEDIUM_KINDS", "").split(",")}
    return event["severity"] == "medium" and event["event"] in selected.intersection(HOST_KINDS)


def normalize(value):
    if (
        not isinstance(value, dict)
        or value.get("event") not in KINDS
        or value.get("severity") not in {"low", "medium", "high"}
    ):
        raise ValueError("invalid security event")
    result = {
        key: value[key]
        for key in [
            "event",
            "severity",
            "first_seen",
            "last_seen",
            "target_ip",
            "target_port",
            "sni",
            "score",
            "confidence_kind",
            "distinct_flows",
            "session_id_variants",
            "malformed_record_count",
            "normalized_clienthello_hash",
            "exact_clienthello_hash",
            "evidence",
            "probe_source_ips",
            "payload_class",
            "window_ms",
            "replay_delay_ms",
            "syn_without_clienthello_flows",
            "detector_version",
        ]
        if key in value
    }
    result.update({key: value[key] for key in EVIDENCE_FLAGS + EVIDENCE_METRICS + BYTE_METRICS if key in value})
    if value["event"] in HOST_KINDS:
        result["host_evidence"] = host_evidence(value.get("host_evidence"), value["event"])
    elif "host_evidence" in value:
        raise ValueError("host evidence attached to a non-host event")
    for key in EVIDENCE_FLAGS:
        if key in result and type(result[key]) is not bool:
            raise ValueError("invalid evidence quality flag")
    for key in BYTE_METRICS:
        if key in result and (type(result[key]) is not int or not 0 <= result[key] <= MAX_BYTES):
            raise ValueError("invalid relayed byte count")
    for key in COUNT_MAPS:
        if key not in value:
            continue
        counts = value[key]
        if (
            not isinstance(counts, dict)
            or len(counts) > 16
            or any(
                not isinstance(label, str) or not 0 < len(label) <= 128
                or type(count) is not int or not 0 <= count <= 10**12
                for label, count in counts.items()
            )
        ):
            raise ValueError("invalid event count summary")
        result[key] = counts
    if "sni_observations" in value:
        names = value["sni_observations"]
        if (
            not isinstance(names, list)
            or len(names) > 16
            or any(
                not isinstance(item, dict)
                or not {"sni", *SNI_FIELDS} <= set(item) <= {"sni", *SNI_FIELDS, *SNI_BYTE_FIELDS}
                or not isinstance(item["sni"], str) or not 0 < len(item["sni"]) <= 253
                or any(type(item[field]) is not int or not 0 <= item[field] <= 10**12 for field in SNI_FIELDS)
                or any(type(item[field]) is not int or not 0 <= item[field] <= MAX_BYTES
                       for field in SNI_BYTE_FIELDS if field in item)
                for item in names
            )
        ):
            raise ValueError("invalid SNI summary")
        result["sni_observations"] = names
    timestamp(result.get("last_seen"))
    if "first_seen" in result:
        timestamp(result["first_seen"])
    for key in [
        "score",
        "distinct_flows",
        "session_id_variants",
        "malformed_record_count",
        "window_ms",
        "replay_delay_ms",
        "syn_without_clienthello_flows",
    ] + list(EVIDENCE_METRICS):
        if key in result and (
            type(result[key]) is not int or not 0 <= result[key] <= 10**12
        ):
            raise ValueError("invalid event metric")
    port = result.get("target_port")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("invalid event port")
    for key in [
        "target_ip",
        "sni",
        "confidence_kind",
        "normalized_clienthello_hash",
        "exact_clienthello_hash",
        "detector_version",
        "payload_class",
    ]:
        if key in result and (
            not isinstance(result[key], str) or len(result[key]) > 512
        ):
            raise ValueError("invalid event text")
    for key in ["evidence", "probe_source_ips"]:
        values = result.get(key, [])
        if (
            not isinstance(values, list)
            or len(values) > 32
            or any(not isinstance(x, str) or len(x) > 512 for x in values)
        ):
            raise ValueError("invalid event evidence")
    identity = value.get("event_id")
    if identity is None:
        # Preserve the legacy fingerprint when adding optional display fields.
        identity_fields = {
            key: item
            for key, item in result.items()
            if key
            not in {
                "payload_class",
                "window_ms",
                "replay_delay_ms",
                "syn_without_clienthello_flows",
                "sni_observations",
            } | set(EVIDENCE_FLAGS) | set(EVIDENCE_METRICS) | set(BYTE_METRICS) | set(COUNT_MAPS)
        }
        identity = hashlib.sha256(
            json.dumps(identity_fields, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
    if not isinstance(identity, str) or not re.fullmatch("[a-f0-9]{32,64}", identity):
        raise ValueError("invalid event identity")
    # Compute legacy identity before reducing precision: separate observations
    # inside one second must keep separate IDs. The wire representation is UTC
    # RFC3339 at second precision, including when replaying older logs.
    for key in ["first_seen", "last_seen"]:
        if key in result:
            result[key] = (
                datetime.fromtimestamp(timestamp(result[key]), timezone.utc)
                .isoformat(timespec="seconds")
                .replace("+00:00", "Z")
            )
    result.update(
        event_id=identity,
        schema_version=1,
        provider=PROVIDER,
        backfill=value.get("backfill") is True,
    )
    if len(json.dumps(result).encode()) > MAX_EVENT_BYTES:
        raise ValueError("security event too large")
    return result


@contextmanager
def database(name):
    path = util.state_dir() / name
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise util.StateError("security database must not be a symlink")
    db = sqlite3.connect(str(path), timeout=10, isolation_level=None)
    db.row_factory = sqlite3.Row
    try:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        db.execute("PRAGMA cache_size=-1024")
        yield db
    finally:
        if db.in_transaction:
            db.rollback()
        db.close()


class EventReader:
    """Checkpoint JSONL positions and queue events in one transaction."""

    def __init__(self, path=None, status_path=None):
        self.path = Path(
            path
            or util.env_opt("SECURITY_EVENT_LOG", "/var/log/xray-honeypot/events.jsonl")
        )
        self.status_path = Path(
            status_path
            or util.env_opt(
                "SECURITY_STATUS_FILE", "/var/log/xray-honeypot/status.json"
            )
        )
        with database("security-outbox.sqlite3") as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS cursors(file_id TEXT PRIMARY KEY, offset INTEGER NOT NULL, path TEXT, seen REAL NOT NULL, initial_end INTEGER NOT NULL DEFAULT 0)"
            )
            if "initial_end" not in {
                row["name"] for row in db.execute("PRAGMA table_info(cursors)")
            }:
                db.execute(
                    "ALTER TABLE cursors ADD COLUMN initial_end INTEGER NOT NULL DEFAULT 0"
                )
            db.execute(
                "CREATE TABLE IF NOT EXISTS outbox(id TEXT PRIMARY KEY, data TEXT NOT NULL, created REAL NOT NULL)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS reader_state(key TEXT PRIMARY KEY,value INTEGER NOT NULL)"
            )

    def scan(self):
        files = (list(self.path.parent.glob(self.path.name + ".[0-9]*"))
                 + list(self.path.parent.glob(self.path.name + "-[0-9]*")) + [self.path])
        files = [
            p
            for p in files
            if p.is_file() and not p.is_symlink() and not p.name.endswith(".gz")
        ]
        files.sort(key=lambda p: p.stat().st_mtime_ns)
        remaining = 128
        with database("security-outbox.sqlite3") as db:
            for path in files:
                if remaining <= 0:
                    break
                fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
                with os.fdopen(fd, "rb") as stream:
                    metadata = os.fstat(stream.fileno())
                    if not stat.S_ISREG(metadata.st_mode):
                        continue
                    key = str(metadata.st_dev) + ":" + str(metadata.st_ino)
                    db.execute("BEGIN IMMEDIATE")
                    previous = db.execute(
                        "SELECT offset,initial_end FROM cursors WHERE file_id=?", (key,)
                    ).fetchone()
                    offset = (
                        previous["offset"]
                        if previous and previous["offset"] <= metadata.st_size
                        else 0
                    )
                    initial_end = (
                        previous["initial_end"]
                        if previous
                        else (
                            metadata.st_size
                            if not db.execute(
                                "SELECT 1 FROM reader_state WHERE key='initialized'"
                            ).fetchone()
                            else 0
                        )
                    )
                    stream.seek(offset)
                    while remaining > 0:
                        position = stream.tell()
                        line = stream.readline(MAX_EVENT_BYTES + 1)
                        if not line or not line.endswith(b"\n"):
                            if len(line) > MAX_EVENT_BYTES:
                                while line and not line.endswith(b"\n"):
                                    line = stream.readline(MAX_EVENT_BYTES + 1)
                                offset = stream.tell()
                                self._count(db, "malformed")
                                remaining -= 1
                                continue
                            stream.seek(position)
                            break
                        try:
                            event = normalize(json.loads(line))
                            event["backfill"] = position < initial_end
                        except (ValueError, KeyError, UnicodeError):
                            self._count(db, "malformed")
                            offset = stream.tell()
                            remaining -= 1
                            continue
                        count = db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0]
                        if count >= MAX_OUTBOX:
                            # Backpressure: leave the file position intact until delivery resumes.
                            stream.seek(position)
                            self._count(db, "queue_full")
                            break
                        db.execute(
                            "INSERT OR IGNORE INTO outbox VALUES(?,?,?)",
                            (
                                event["event_id"],
                                json.dumps(event, separators=(",", ":")),
                                time.time(),
                            ),
                        )
                        offset = stream.tell()
                        remaining -= 1
                    db.execute(
                        "INSERT OR REPLACE INTO cursors VALUES(?,?,?,?,?)",
                        (key, offset, str(path), time.time(), initial_end),
                    )
                    db.execute("COMMIT")
            if files:
                db.execute("INSERT OR IGNORE INTO reader_state VALUES('initialized',1)")
            db.execute("DELETE FROM cursors WHERE seen<?", (time.time() - 30 * 86400,))

    @staticmethod
    def _count(db, key):
        db.execute(
            "INSERT INTO reader_state VALUES(?,1) ON CONFLICT(key) DO UPDATE SET value=value+1",
            (key,),
        )

    def batch(self):
        result = []
        size = 0
        with database("security-outbox.sqlite3") as db:
            for row in db.execute(
                "SELECT data FROM outbox ORDER BY created,id LIMIT ?", (MAX_BATCH,)
            ):
                if size + len(row["data"].encode()) > MAX_BATCH_BYTES:
                    break
                result.append(json.loads(row["data"]))
                size += len(row["data"].encode())
        return result

    def acknowledge(self, identities):
        with database("security-outbox.sqlite3") as db:
            db.execute("BEGIN IMMEDIATE")
            db.executemany(
                "DELETE FROM outbox WHERE id=?",
                ((identity,) for identity in identities),
            )
            db.execute("COMMIT")

    def status(self):
        raw = util.load_json(self.status_path)
        status = {
            "provider": PROVIDER,
            "available": False,
            "updated_at": raw.get("updated_at"),
            "version": raw.get("version"),
            "running": raw.get("running") is True,
            "mode": raw.get("mode", "tls_observation"),
        }
        try:
            status["updated_at"] = (
                datetime.fromtimestamp(timestamp(raw["updated_at"]), timezone.utc)
                .isoformat(timespec="seconds")
                .replace("+00:00", "Z")
            )
            status["available"] = (
                status["running"]
                and -30 <= time.time() - timestamp(raw["updated_at"]) < 90
            )
        except (ValueError, KeyError):
            pass
        stats = raw.get("stats") or {}
        allowed = [
            "Packets",
            "EntryPackets",
            "Alerts",
            "TrackedFlows",
            "TLS13ClientHellos",
            "FlowEvictions",
            "BufferOverflows",
            "ParseWarnings",
            "RateLimitedAlerts",
            "AlertWriteFailures",
            "ReplayHistoryEvictions",
            "AnomalySourceEvictions",
            "AnomalySampleDrops",
            "ReplayHistoryEntries",
            "ProbeResponseSampleDrops",
            "ProbeResponseRecordDrops",
            "ProbeResponseDetailEvents",
            "ProbeResponseDetailWriteFailures",
            "ProbeResponseCaptureGaps",
            "MidstreamPacketsIgnored",
            "EmptyConnectionsFinalized",
            "EmptyConnectionEvictions",
            "DistributedSYNCampaigns",
            "ActiveDistributedSYNCampaigns",
            "UnexpectedSNIHellos",
            "KnownClients",
            "UnauthenticatedRealityHellos",
            "RealityDecisionDrops",
            "KnownClientSignalsSuppressed",
            "PersistentSNISources",
        ]
        status["stats"] = {
            key: stats[key]
            for key in allowed
            if type(stats.get(key)) is int and stats[key] >= 0
        }
        status["capture_dropped"] = (
            raw.get("capture_dropped", 0)
            if type(raw.get("capture_dropped", 0)) is int
            else 0
        )
        status["rss_bytes"] = (
            raw.get("rss_bytes", 0) if type(raw.get("rss_bytes", 0)) is int else 0
        )
        if type(raw.get("capture_stats_available")) is bool:
            status["capture_stats_available"] = raw["capture_stats_available"]
        names = raw.get("monitored_server_names")
        if isinstance(names, list) and len(names) <= 32 and all(isinstance(x, str) and len(x) <= 253 for x in names):
            status["monitored_server_names"] = names
        limits = raw.get("limits")
        if isinstance(limits, dict):
            status["limits"] = {key: value for key, value in limits.items()
                                if key in SENSOR_LIMITS and type(value) is int and 0 <= value <= 10**12}
        clients = raw.get("client_attribution")
        if isinstance(clients, dict) and type(clients.get("available")) is bool:
            status["client_attribution"] = {
                "available": clients["available"],
                "known_clients": clients["known_clients"]
                if type(clients.get("known_clients")) is int and clients["known_clients"] >= 0 else 0,
            }
            if isinstance(clients.get("error"), str) and clients["error"]:
                status["client_attribution"]["error"] = clients["error"][:200]
        if "host_monitoring" in raw:
            try:
                status["host_monitoring"] = host_status(raw["host_monitoring"])
            except ValueError:
                status["host_monitoring"] = {"enabled": True, "state_available": False}
        with database("security-outbox.sqlite3") as db:
            status["pending"] = db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0]
            status["reader_counters"] = {
                row["key"]: row["value"]
                for row in db.execute(
                    "SELECT key,value FROM reader_state WHERE key!='initialized'"
                )
            }
        return status


class EventStore:
    def __init__(self):
        with database("security-events.sqlite3") as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS events(node TEXT NOT NULL,id TEXT NOT NULL,observed REAL NOT NULL,received REAL NOT NULL,kind TEXT NOT NULL,severity TEXT NOT NULL,data TEXT NOT NULL,notification TEXT NOT NULL,attempts INTEGER NOT NULL DEFAULT 0,retry_at REAL NOT NULL DEFAULT 0,PRIMARY KEY(node,id))"
            )
            db.execute("CREATE INDEX IF NOT EXISTS events_received ON events(received)")
            db.execute("CREATE INDEX IF NOT EXISTS events_observed ON events(observed)")
            # Window counts should not fetch the large JSON payload for every
            # event in a node's history. Cover both node and fleet overview paths.
            db.execute(
                "CREATE INDEX IF NOT EXISTS events_node_window ON events(node,observed,severity,kind)"
            )
            db.execute(
                "CREATE INDEX IF NOT EXISTS events_fleet_window ON events(observed,node,severity,kind)"
            )
            # Restrict detail candidates before sorting high risks ahead of
            # medium events; low observations must not drive payload reads.
            db.execute(
                "CREATE INDEX IF NOT EXISTS events_node_risk_window ON events(node,observed DESC) "
                "WHERE severity IN ('high','medium')"
            )
            db.execute(
                "CREATE INDEX IF NOT EXISTS events_fleet_risk_window ON events(observed DESC) "
                "WHERE severity IN ('high','medium')"
            )
            db.execute(
                "CREATE INDEX IF NOT EXISTS events_notification ON events(notification,retry_at)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS sensors(node TEXT PRIMARY KEY,received REAL NOT NULL,data TEXT NOT NULL)"
            )
        try:
            self.ip_context = ip_enrichment.IPContext()
        except Exception as exc:
            print("IP context disabled: " + type(exc).__name__, flush=True)
            self.ip_context = None

    def enrich(self, values):
        if self.ip_context:
            return self.ip_context.events(values)
        return [
            dict(
                value,
                source_info={
                    ip: {"status": "unavailable"}
                    for ip in value.get("probe_source_ips") or []
                },
            )
            for value in values
        ]

    def ingest(self, node, events, status):
        if (
            not util.valid_node_name(node)
            or not isinstance(events, list)
            or len(events) > MAX_BATCH
        ):
            raise ValueError("invalid event batch")
        clean = [normalize(value) for value in events]
        if len(json.dumps(clean).encode()) > MAX_BATCH_BYTES:
            raise ValueError("event batch too large")
        if not isinstance(status, dict) or len(json.dumps(status).encode()) > 8192:
            raise ValueError("invalid sensor status")
        for key in ["available", "running", "capture_stats_available"]:
            if key in status and type(status[key]) is not bool:
                raise ValueError("invalid sensor state")
        for key in ["capture_dropped", "rss_bytes", "pending"]:
            if key in status and (
                type(status[key]) is not int or not 0 <= status[key] <= 10**12
            ):
                raise ValueError("invalid sensor counter")
        limits = status.get("limits", {})
        if (not isinstance(limits, dict) or not set(limits).issubset(SENSOR_LIMITS)
                or any(type(v) is not int or not 0 <= v <= 10**12 for v in limits.values())):
            raise ValueError("invalid sensor limits")
        names = status.get("monitored_server_names", [])
        if (not isinstance(names, list) or len(names) > 32
                or any(not isinstance(x, str) or len(x) > 253 for x in names)):
            raise ValueError("invalid sensor scope")
        stats = status.get("stats") or {}
        if (
            not isinstance(stats, dict)
            or len(stats) > 32
            or any(type(value) is not int or value < 0 for value in stats.values())
        ):
            raise ValueError("invalid sensor metrics")
        now = time.time()
        if "host_monitoring" in status:
            status = dict(status, host_monitoring=host_status(status["host_monitoring"]))
        with database("security-events.sqlite3") as db:
            db.execute("BEGIN IMMEDIATE")
            for event in clean:
                notification = (
                    "pending"
                    if immediate_security_notification(event)
                    else "summary"
                )
                db.execute(
                    "INSERT OR IGNORE INTO events(node,id,observed,received,kind,severity,data,notification) VALUES(?,?,?,?,?,?,?,?)",
                    (
                        node,
                        event["event_id"],
                        timestamp(event["last_seen"]),
                        now,
                        event["event"],
                        event["severity"],
                        json.dumps(event, separators=(",", ":")),
                        notification,
                    ),
                )
            db.execute(
                "INSERT OR REPLACE INTO sensors VALUES(?,?,?)",
                (node, now, json.dumps(status, separators=(",", ":"))),
            )
            cutoff = now - 30 * 86400
            db.execute("DELETE FROM events WHERE observed<? OR received<?", (cutoff, cutoff))
            db.execute("COMMIT")
        self.enrich(
            [value for value in clean if value["severity"] in {"high", "medium"}]
        )
        return [event["event_id"] for event in clean]

    def sensor(self, node):
        with database("security-events.sqlite3") as db:
            row = db.execute(
                "SELECT received,data FROM sensors WHERE node=?", (node,)
            ).fetchone()
            if not row:
                return {"provider": PROVIDER, "available": False, "configured": False}
            result = json.loads(row["data"])
            result["configured"] = True
            result["report_age"] = max(0, time.time() - row["received"])
            result["available"] = (
                result.get("available") is True and result["report_age"] < 90
            )
            return result

    def recent(self, node="", limit=10):
        limit = max(1, min(20, int(limit)))
        with database("security-events.sqlite3") as db:
            rows = db.execute(
                "SELECT node,id,data FROM events "
                + ("WHERE node=? " if node else "")
                + "ORDER BY received DESC LIMIT ?",
                ((node, limit) if node else (limit,)),
            ).fetchall()
            values = [dict(json.loads(row["data"]), node=row["node"]) for row in rows]
        return self.enrich(values)

    def detail(self, node, identity):
        with database("security-events.sqlite3") as db:
            if not re.fullmatch("[a-f0-9]{16,64}", identity):
                return None
            matches = db.execute(
                "SELECT data FROM events WHERE node=? AND id LIKE ? LIMIT 2",
                (node, identity + "%"),
            ).fetchall()
            value = (
                dict(json.loads(matches[0]["data"]), node=node)
                if len(matches) == 1
                else None
            )
        return self.enrich([value])[0] if value else None

    def summary(self, start, end):
        with database("security-events.sqlite3") as db:
            rows = db.execute(
                "SELECT node,severity,kind,COUNT(*) AS count FROM events WHERE received>=? AND received<? GROUP BY node,severity,kind ORDER BY node,severity,kind",
                (start, end),
            ).fetchall()
            return [dict(row) for row in rows]

    def risk_report(self, start, end, node=""):
        """Count the whole observation window; sample high risks before noise.

        A backfilled event keeps its actual observation time, and low first-flight
        observations never displace a high/medium event in the detail sample.
        """
        if not 0 < end - start <= 31 * 86400:
            raise ValueError("invalid security window")
        if node and not util.valid_node_name(node):
            raise ValueError("invalid security node")
        clause = "observed>=? AND observed<?" + (" AND node=?" if node else "")
        params = (start, end, node) if node else (start, end)
        with database("security-events.sqlite3") as db:
            db.execute("BEGIN")
            counts = db.execute(
                "SELECT node,severity,kind,COUNT(*) AS count,MAX(observed) AS last_seen "
                "FROM events WHERE " + clause + " GROUP BY node,severity,kind",
                params,
            ).fetchall()
            hour_start = max(start, end - 3600)
            hour_params = (hour_start, end, node) if node else (hour_start, end)
            recent_counts = db.execute(
                "SELECT severity,COUNT(*) AS count FROM events WHERE "
                + clause
                + " GROUP BY severity",
                hour_params,
            ).fetchall()
            samples = db.execute(
                "SELECT node,data FROM events WHERE "
                + clause
                + " AND severity IN ('high','medium') "
                "ORDER BY CASE severity WHEN 'high' THEN 0 ELSE 1 END,observed DESC LIMIT 4",
                params,
            ).fetchall()
            db.execute("COMMIT")
        return {
            "start": start,
            "end": end,
            "counts": [dict(row) for row in counts],
            "last_hour": {row["severity"]: row["count"] for row in recent_counts},
            "events": self.enrich(
                [dict(json.loads(row["data"]), node=row["node"]) for row in samples]
            ),
        }

    def pending(self):
        with database("security-events.sqlite3") as db:
            row = db.execute(
                "SELECT node,id,data,attempts FROM events WHERE notification='pending' AND retry_at<=? ORDER BY received LIMIT 1",
                (time.time(),),
            ).fetchone()
            return dict(row) if row else None

    def notified(self, node, identity, ok):
        with database("security-events.sqlite3") as db:
            if ok:
                db.execute(
                    "UPDATE events SET notification='sent' WHERE node=? AND id=?",
                    (node, identity),
                )
            else:
                db.execute(
                    "UPDATE events SET attempts=attempts+1,retry_at=?+MIN(300,5*(1 << MIN(attempts,6))) WHERE node=? AND id=?",
                    (time.time(), node, identity),
                )


def agent_worker(name, base, token):
    """Separate worker: a failed traffic sample never blocks security reporting."""
    reader = EventReader()
    while True:
        try:
            reader.scan()
            batch = reader.batch()
            result = util.http_json(
                "POST",
                base + "/v1/events",
                token,
                {"name": name, "events": batch, "status": reader.status()},
                timeout=10,
            )
            reader.acknowledge(result.get("ack") or [])
            delay = 1 if batch else 10
        except Exception as exc:
            print("security reporting retry: " + type(exc).__name__, flush=True)
            delay = 5
        time.sleep(delay)
