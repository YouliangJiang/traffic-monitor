"""Optional health checks for a two-port relay chain entry service."""
from __future__ import annotations

import ipaddress
import os
from pathlib import Path
import socket
import ssl
import sys
import time

ENTRY_PORT = int(os.environ.get("TRAFFIC_CHAIN_ENTRY_PORT", "20443") or "20443")
CARRIER_PORT = int(os.environ.get("TRAFFIC_CHAIN_CARRIER_PORT", "21443") or "21443")
COVER_NAME = os.environ.get("TRAFFIC_CHAIN_COVER_NAME", "cover.example") or "cover.example"
CHAIN_SERVICE = os.environ.get("TRAFFIC_CHAIN_SERVICE", "relay-chain") or "relay-chain"


def _carrier_counts(rows, counts):
    for line in rows:
        fields = line.split()
        if len(fields) < 4 or fields[3] != "01":
            continue
        _, _, local_port = fields[1].rpartition(":")
        try:
            if int(local_port, 16) != CARRIER_PORT:
                continue
            raw = bytes.fromhex(fields[2].partition(":")[0])
            if sys.byteorder == "little":
                raw = b"".join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4))
            address = ipaddress.ip_address(raw)
        except ValueError:
            continue
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        if not address.is_loopback and not address.is_unspecified:
            counts[address.version] += 1


def carrier_counts():
    counts = {4: 0, 6: 0}
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with Path(path).open(encoding="ascii") as rows:
                _carrier_counts(rows, counts)
        except OSError:
            continue
    return counts


def cover_tls_ms():
    """Validate the configured TLS cover target through the local entry port."""
    start = time.monotonic()
    try:
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.set_alpn_protocols(["h2", "http/1.1"])
        with socket.create_connection(("127.0.0.1", ENTRY_PORT), timeout=2) as conn:
            with context.wrap_socket(conn, server_hostname=COVER_NAME):
                return round((time.monotonic() - start) * 1000)
    except OSError:
        return None


def update_service(services):
    """Retain the fleet's service schema and replace the two chain outcomes."""
    for service in services:
        ports = service.get("ports") or []
        if service.get("name") != CHAIN_SERVICE or {p["port"] for p in ports} != {ENTRY_PORT, CARRIER_PORT}:
            continue
        counts = carrier_counts()
        connected = bool(sum(counts.values()))
        latency = cover_tls_ms() if connected else None
        for item in ports:
            item["ok"] = connected if item["port"] == CARRIER_PORT else latency is not None
        service["ok"] = all(item["ok"] for item in ports)
        service["carrier_ipv4"], service["carrier_ipv6"] = counts[4], counts[6]
        service["cover_tls_ms"] = latency
        return
