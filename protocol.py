"""Validated boundaries for the hub protocol and persisted billing policy."""
from __future__ import annotations
from dataclasses import dataclass
import math
from typing import Any, Optional
import util


def integer(value: Any, name: str, minimum: int, maximum: Optional[int] = None) -> int:
    if type(value) is not int or value < minimum or (maximum is not None and value > maximum):
        raise ValueError(f'invalid {name}')
    return value


def cap(value: Any) -> Optional[int]:
    return None if value is None else integer(value, 'cap_bytes', 1, 10**18)


def spike_limit(value: Any, name: str = 'spike_bytes') -> Optional[int]:
    return None if value is None else integer(value, name, 1, 10**18)


def billing_mode(value: Any) -> str:
    if value is None:
        return 'both'
    if type(value) is not str or value not in util.BILLING_MODES:
        raise ValueError('invalid billing_mode')
    return value


@dataclass(frozen=True)
class Billing:
    cap_bytes: Optional[int]
    reset_day: int
    reset_time: str = '00:00:00'
    reset_set: bool = True
    billing_mode: str = 'both'

    @classmethod
    def parse(cls, value: dict[str, Any]) -> 'Billing':
        flag = value.get('reset_set', True)
        if type(flag) is not bool:
            raise ValueError('invalid reset_set')
        return cls(
            cap(value.get('cap_bytes')),
            integer(value.get('reset_day', 1), 'reset_day', 1, 31),
            util.parse_reset_time(value.get('reset_time') or '00:00:00'),
            flag,
            billing_mode(value.get('billing_mode')),
        )


def snapshot(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or value.get('ledger_ok') is not True:
        raise ValueError('snapshot requires valid accounting')
    for key in ['period_rx', 'period_tx', 'period_total', 'today_rx', 'today_tx', 'today_total']:
        integer(value.get(key), key, 0, 10**18)
    for key in ['win_10m_rx', 'win_10m_tx', 'win_60m_rx', 'win_60m_tx']:
        if key in value and value[key] is not None:
            integer(value.get(key), key, 0, 10**18)
    if value['period_total'] != value['period_rx'] + value['period_tx']:
        raise ValueError('inconsistent period_total')
    mode = billing_mode(value.get('billing_mode'))
    if 'period_billed' in value and value['period_billed'] is not None:
        billed = integer(value['period_billed'], 'period_billed', 0, 10**18)
        if billed != util.billed_bytes(value['period_rx'], value['period_tx'], mode):
            raise ValueError('inconsistent period_billed')
    for key in ['ts', 'period_start', 'period_end']:
        from report import parse_iso_datetime
        if not isinstance(value.get(key), str) or parse_iso_datetime(value[key]) is None:
            raise ValueError('invalid snapshot timestamp')
    for key in ['mem_total', 'mem_available', 'swap_total', 'swap_free', 'disk_total', 'disk_used', 'disk_avail']:
        integer(value.get(key, 0), key, 0, 2**63-1)
    if 'disks' in value and value['disks'] is not None:
        disks = value['disks']
        if not isinstance(disks, list) or len(disks) > util.MAX_DISKS:
            raise ValueError('invalid disk snapshot')
        seen_mounts: set[str] = set()
        total_sum = used_sum = avail_sum = 0
        for disk in disks:
            if not isinstance(disk, dict):
                raise ValueError('invalid disk entry')
            mount = disk.get('mount')
            if type(mount) is not str or not mount.startswith('/') or len(mount) > 128 or any(ord(ch) < 32 for ch in mount):
                raise ValueError('invalid disk mount')
            if mount in seen_mounts:
                raise ValueError('duplicate disk mount')
            seen_mounts.add(mount)
            dtotal = integer(disk.get('total'), 'disk.total', 0, 2**63-1)
            dused = integer(disk.get('used'), 'disk.used', 0, 2**63-1)
            davail = integer(disk.get('avail'), 'disk.avail', 0, 2**63-1)
            if dused > dtotal or davail > dtotal:
                raise ValueError('inconsistent disk entry')
            total_sum += dtotal
            used_sum += dused
            avail_sum += davail
        if disks and (
            value.get('disk_total', 0) != total_sum
            or value.get('disk_used', 0) != used_sum
            or value.get('disk_avail', 0) != avail_sum
        ):
            raise ValueError('inconsistent disk totals')
    for key in ['cpu_pct','steal_pct','load1','net_rx_bps','net_tx_bps','net_window_sec','uptime_sec']:
        number = value.get(key, 0)
        if type(number) not in {int, float} or not math.isfinite(number) or number < 0:
            raise ValueError('invalid snapshot metric')
    services = value.get('svc') or []
    if not isinstance(services, list) or len(services) > util.MAX_SVC:
        raise ValueError('invalid service snapshot')
    for service in services:
        if not isinstance(service, dict) or not util.valid_node_name(service.get('name') or '') or type(service.get('ok')) is not bool:
            raise ValueError('invalid service status')
        integer(service.get('rss',0), 'rss',0,2**63-1)
        ports=service.get('ports') or []
        if not isinstance(ports,list) or len(ports)>util.MAX_SVC_PORTS:
            raise ValueError('invalid service ports')
        for port in ports:
            if not isinstance(port,dict) or type(port.get('ok')) is not bool:
                raise ValueError('invalid port status')
            integer(port.get('port'),'port',1,65535)
    status=value.get('cut') or {}
    if not isinstance(status,dict) or status.get('want','pass') not in {'cut','pass'} or status.get('applied','pass') not in {'cut','pass'}:
        raise ValueError('invalid protection status')
    return value


def job_params(kind: str, value: Any) -> dict[str, Any]:
    if kind not in {'bw', 'nic', 'rtt'} or not isinstance(value, dict):
        raise ValueError('invalid measurement job')
    result = {}
    if 'seconds' in value:
        seconds = value['seconds']
        if type(seconds) not in {int, float} or not math.isfinite(seconds) or not 1 <= seconds <= 15:
            raise ValueError('invalid measurement duration')
        result['seconds'] = seconds
    if 'samples' in value:
        result['samples'] = integer(value['samples'], 'samples', 3, 5)
    return result
