from __future__ import annotations

import concurrent.futures as _futures
import contextlib as _contextlib
import functools as _functools
import http.client as _httpclient
import io as _io
import json as _json
import os as _os
import shutil as _shutil
import socket as _socket
import struct as _struct
import subprocess as _subprocess
import sys as _sys
import tarfile as _tarfile
import threading as _threading
import time as _time
import urllib.error as _urlerror
import urllib.parse as _urlparse
import urllib.request as _urlrequest
from collections import Counter as _Counter
from collections.abc import Callable, Iterator
from typing import Any, TypeVar

NETEM_KEYS = (
    "delay_ms", "jitter_ms", "loss_pct", "loss_burst", "duplicate_pct",
    "corrupt_pct", "reorder_pct", "rate_kbit", "limit",
)  # fmt: skip
MATCH_KEYS = ("tcp_flags", "after_bytes", "after_s", "connections_pct", "dns_names")
CGROUP_KEYS = ("freeze", "cpu_max_cores", "cpuset_cpus", "memory_high_bytes", "memory_max_bytes",
               "io_max")  # fmt: skip
DIRECTIONS = ("egress", "ingress", "both")


class TeletapError(Exception):
    """An error reported by teletap or kubectl."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class _ConnectionLost(TeletapError):
    pass


Column = tuple[str, "str | Callable[[dict], Any]"]


class Table(list):
    """Rows as dicts. errors has "node: error" for each node whose rows are missing."""

    def __init__(self, rows: Any = (), columns: tuple[Column, ...] = (), errors: Any = ()):
        super().__init__(rows)
        self.columns = columns
        self.errors: list[str] = list(errors)

    def __getitem__(self, i: Any) -> Any:
        v = super().__getitem__(i)
        return Table(v, self.columns, self.errors) if isinstance(i, slice) else v

    def where(self, **match: Any) -> Table:
        return Table((r for r in self if _matches(r, match)), self.columns, self.errors)

    def __repr__(self) -> str:
        return "\n".join([self._rows_text(), *(f"ERROR {e}" for e in self.errors)])

    def _rows_text(self) -> str:
        if not self:
            return "(no rows)"
        cols = self.columns or tuple(
            (k.upper(), k) for k, v in self[0].items() if not isinstance(v, (dict, list))
        )
        cells = [[h for h, _ in cols]]
        for r in self:
            cells.append([_cell(f(r) if callable(f) else r.get(f)) for _, f in cols])
        widths = [max(len(row[i]) for row in cells) for i in range(len(cols))]
        lines = ["  ".join(c.ljust(w) for c, w in zip(row, widths, strict=True)).rstrip()
                 for row in cells]  # fmt: skip
        return "\n".join(lines)

    __str__ = __repr__


def _cell(v: Any) -> str:
    if v is None:
        return "-"
    if isinstance(v, float):
        return f"{v:.2f}"
    if isinstance(v, (list, tuple)):
        return ",".join(map(str, v)) or "-"
    return str(v)


def _matches(row: dict, match: dict) -> bool:
    for k, want in match.items():
        v = row.get(k)
        if callable(want):
            if not want(v):
                return False
        elif v != want:
            return False
    return True


POD_COLUMNS: tuple[Column, ...] = (
    ("POD", lambda p: f"{p['namespace']}/{p['name']}"),
    ("NODE", "node"),
    ("IP", lambda p: "host network" if p["host_network"] else ",".join(p["ips"])),
    ("LABELS", lambda p: ",".join(f"{k}={v}" for k, v in sorted(p["labels"].items()))),
)
SERVICE_COLUMNS: tuple[Column, ...] = (
    ("SERVICE", lambda s: f"{s['namespace']}/{s['name']}"),
    ("TYPE", "type"),
    ("CLUSTER_IP", "cluster_ips"),
    ("PORTS", lambda s: _svc_ports(s["ports"])),
    ("ENDPOINTS", "endpoints"),
)
SOCKET_COLUMNS: tuple[Column, ...] = (
    ("COMMAND", "command"), ("PID", "pid"), ("FD", "fd"), ("POD", "pod"),
    ("CONTAINER", "container"), ("PROTO", "proto"), ("LOCAL", lambda r: _addr(r["local"])),
    ("REMOTE", lambda r: _addr(r["remote"])), ("PEER", "remote_name"),
    ("STATE", "state"),
    ("RTT_MS", lambda r: (r.get("tcp") or {}).get("rtt_ms")),
    ("RETRANS", lambda r: (r.get("tcp") or {}).get("total_retrans")),
    ("CWND", lambda r: (r.get("tcp") or {}).get("cwnd")),
    ("SENDQ", "send_q"), ("RECVQ", "recv_q"), ("NODE", "node"),
)  # fmt: skip
CONNTRACK_COLUMNS: tuple[Column, ...] = (
    ("PROTO", "proto"), ("STATE", "state"), ("ORIGINAL", lambda r: _flow(r["original"])),
    ("REPLY", lambda r: _flow(r["reply"])), ("NAT", lambda r: _nat(r)),
    ("PEER", lambda r: _ct_peer(r)),
    ("TIMEOUT", "timeout_s"), ("PODS", "pods"), ("NODE", "node"),
)  # fmt: skip
INFO_COLUMNS: tuple[Column, ...] = (
    ("NODE", "node"), ("VERSION", "version"), ("KERNEL", "kernel"),
    ("TRACING", lambda r: _feature(r, "tracing")),
    ("SOCKET_OWNERS", lambda r: _feature(r, "socket_owners")),
    ("PROCESS_EVENTS", lambda r: _feature(r, "process_events")),
    ("PROFILE", lambda r: _feature(r, "profile")),
)  # fmt: skip
STATS_COLUMNS: tuple[Column, ...] = (
    ("POD", "pod"), ("CONTAINER", "container"),
    ("CPU", lambda r: _get(r, "cpu", "usage_cores")),
    ("LIMIT", lambda r: _get(r, "cpu", "limit_cores")),
    ("THROTTLED%", lambda r: _get(r, "cpu", "throttled_pct")),
    ("MEM_MIB", lambda r: _mib(_get(r, "memory", "working_set_bytes"))),
    ("LIMIT_MIB", lambda r: _mib(_get(r, "memory", "limit_bytes"))),
    ("MEM%", lambda r: _get(r, "memory", "limit_utilization_pct")),
    ("OOM", lambda r: _get(r, "memory", "oom_kills")),
    ("CPU_PSI%", lambda r: _get(r, "pressure", "cpu_some_pct")),
    ("MEM_PSI%", lambda r: _get(r, "pressure", "memory_some_pct")),
    ("IO_PSI%", lambda r: _get(r, "pressure", "io_some_pct")),
    ("PIDS", lambda r: _get(r, "pids", "count")),
    ("RETRANS", lambda r: _get(r, "network", "retransmits")),
    ("DROPS", lambda r: _drops(_get(r, "network", "drops") or {})),
    ("NODE", "node"),
)  # fmt: skip
PERF_COLUMNS: tuple[Column, ...] = (
    ("INSTR_G", lambda r: _giga(_get(r, "perf", "instructions"))),
    ("CYCLES_G", lambda r: _giga(_get(r, "perf", "cycles"))),
    ("PERF_ERROR", lambda r: _get(r, "perf", "error")),
)  # fmt: skip
FILE_COLUMNS: tuple[Column, ...] = (
    ("MODE", "mode"), ("UID", "uid"), ("GID", "gid"), ("SIZE", "size_bytes"),
    ("MODIFIED", "modified"), ("TYPE", "type"),
    ("NAME", lambda r: r["name"] + (f" -> {r['link_target']}" if r.get("link_target") else "")),
)  # fmt: skip


def _filesystems(r: dict) -> str:
    """Mountpoints with their disk and use, such as "/data=253:16 12%"; "-" without a disk."""
    out = []
    for f in r.get("filesystems", []):
        cap = f.get("capacity_bytes")
        use = f" {100 * f.get('usage_bytes', 0) // cap}%" if cap else ""
        out.append(f"{f['mountpoint']}={f.get('device', '-')}{use}")
    return " ".join(out) or "-"


def _addr(a: dict | None) -> str:
    if not a:
        return "*"
    ip = f"[{a['ip']}]" if ":" in a["ip"] else a["ip"]
    return f"{ip}:{a['port']}" if a.get("port") else ip


def _flow(f: dict) -> str:
    return f"{_addr(f['src'])} -> {_addr(f['dst'])}"


def _nat(r: dict) -> str:
    parts = [f"{k} {_addr(r[k])}" for k in ("dnat", "snat") if r.get(k)]
    return ", ".join(parts) or "-"


def _ct_peer(r: dict) -> str:
    dst, dnat = r.get("dst_name"), r.get("dnat_name")
    if dst and dnat and dst != dnat:
        return f"{dst} -> {dnat}"
    return dst or dnat or "-"


def _get(row: dict, *path: str) -> Any:
    for k in path:
        if not isinstance(row, dict):
            return None
        row = row.get(k)
    return row


def _mib(v: Any) -> Any:
    return None if v is None else round(v / 2**20, 1)


def _giga(v: Any) -> Any:
    return None if v is None else round(v / 1e9, 3)


SAMPLE_COLUMNS: tuple[Column, ...] = (("TIME", lambda r: r["time"][11:23]),) + STATS_COLUMNS
SUMMARY_COLUMNS: tuple[Column, ...] = (
    ("POD", "pod"), ("CONTAINER", "container"), ("SAMPLES", "samples"),
    ("CPU_AVG", lambda r: _get(r, "cpu", "usage_cores", "avg")),
    ("CPU_P95", lambda r: _get(r, "cpu", "usage_cores", "p95")),
    ("CPU_MAX", lambda r: _get(r, "cpu", "usage_cores", "max")),
    ("THROTTLED%", lambda r: _get(r, "cpu", "throttled_pct", "avg")),
    ("MEM_MAX_MIB", lambda r: _mib(_get(r, "memory", "working_set_bytes", "max"))),
    ("MEM%_MAX", lambda r: _get(r, "memory", "limit_utilization_pct", "max")),
    ("OOM", lambda r: _get(r, "memory", "oom_kills", "delta")),
    ("CPU_PSI%", lambda r: _get(r, "pressure", "cpu_some_pct", "avg")),
    ("MEM_PSI%", lambda r: _get(r, "pressure", "memory_some_pct", "avg")),
    ("RETRANS", lambda r: _get(r, "network", "retransmits", "delta")),
    ("NODE", "node"),
)  # fmt: skip
PROFILE_COLUMNS: tuple[Column, ...] = (
    ("POD", "pod"), ("CONTAINER", "container"), ("PID", "pid"), ("COMMAND", "command"),
    ("CPU", "usage_cores"), ("SAMPLES", "samples"), ("UNRESOLVED%", "unresolved_pct"),
    ("TOP", lambda r: r["functions"][0]["name"] if r["functions"] else None),
    ("SELF%", lambda r: r["functions"][0]["self_pct"] if r["functions"] else None),
    ("NODE", "node"),
)  # fmt: skip
FUNCTION_COLUMNS: tuple[Column, ...] = (
    ("SELF%", "self_pct"), ("TOTAL%", "total_pct"), ("FUNCTION", "name"),
)  # fmt: skip
STACK_COLUMNS: tuple[Column, ...] = (
    ("%", "pct"), ("SAMPLES", "samples"), ("STACK", lambda r: " < ".join(r["frames"])),
)  # fmt: skip
COMPARE_COLUMNS: tuple[Column, ...] = (
    ("POD", "pod"), ("CONTAINER", "container"), ("FIELD", "field"), ("BEFORE", "before"),
    ("AFTER", "after"), ("CHANGE%", "change_pct"),
)  # fmt: skip


def _drops(drops: dict[str, int]) -> str:
    return ",".join(f"{k}={v}" for k, v in sorted(drops.items(), key=lambda kv: -kv[1]))


def _svc_ports(ports: list[dict]) -> str:
    parts = []
    for p in ports:
        tp = p.get("target_port")
        spec = f"{p['port']}->{tp}" if tp and tp != p["port"] else str(p["port"])
        parts.append(f"{spec}/{p.get('protocol', 'tcp')}")
    return ",".join(parts) or "-"


COUNTERS = ("matched", "connections", "answered")
INSTALL_COLUMNS: tuple[Column, ...] = (
    ("POD", "pod"), ("INTERFACE", "interface"), ("DIRECTION", "direction"), ("PACKETS", "packets"),
    ("BYTES", "bytes"), ("DROPS", "drops"), ("QUEUED", "queued"), ("NODE", "node"),
)  # fmt: skip
CGROUP_COLUMNS: tuple[Column, ...] = (
    ("POD", "pod"), ("CONTAINER", "container"), ("FILE", "file"), ("DEVICE", "device"),
    ("VALUE", "value"), ("ORIGINAL", "original"), ("HELD_BY", "held_by"),
    ("OVERWRITTEN", "overwritten"), ("NODE", "node"),
)  # fmt: skip
SYSCALL_COLUMNS: tuple[Column, ...] = (
    ("POD", "pod"), ("CONTAINER", "container"), ("PID", "pid"), ("COMMAND", "command"),
    ("FAILED", "failed"), ("DELAYED", "delayed"), ("HELD", "held"),
    ("HOLDING", lambda r: " ".join(map(str, r.get("holding", [])))), ("ENDED", "ended"),
    ("ERROR", "error"), ("NODE", "node"),
)  # fmt: skip
KILL_COLUMNS: tuple[Column, ...] = (
    ("POD", "pod"), ("LOCAL", lambda r: _addr(r.get("local"))),
    ("REMOTE", lambda r: _addr(r.get("remote"))), ("STATE", "state"), ("ERROR", "error"),
    ("NODE", "node"),
)  # fmt: skip
EVENT_COLUMNS: tuple[Column, ...] = (
    ("TIME", lambda e: e["time"][11:26]), ("POD", "pod"), ("EVENT", "event_name"),
    ("PROTO", "network_transport"),
    ("SRC", lambda e: _endpoint(e, "source")), ("DST", lambda e: _endpoint(e, "destination")),
    ("PEER", "destination_name"),
    ("DETAIL", lambda e: _event_detail(e)), ("NODE", "node"),
)  # fmt: skip


def _endpoint(e: dict, end: str) -> str:
    addr, port = e.get(f"{end}_address", ""), e.get(f"{end}_port")
    if not addr or not port:
        return addr
    return f"[{addr}]:{port}" if ":" in addr else f"{addr}:{port}"


def _event_detail(e: dict) -> str:
    if e["event_name"] == "tcp.connect":
        return f"{e.get('duration_ms', 0):.1f} ms"
    if e["event_name"] == "tcp.state":
        return f"{e.get('tcp_old_state', '')} -> {e.get('tcp_state', '')}"
    if e["event_name"] == "skb.drop":
        return e.get("drop_reason", "")
    if e["event_name"] == "container.start":
        return f"{e.get('container', '')} pid {e.get('pid', '')}"
    if e["event_name"] == "container.exit":
        return (
            f"{e.get('container', '')} code {e.get('exit_code', '')} {e.get('reason', '')}".rstrip()
        )
    if e["event_name"] == "container.oom_kill":
        return " ".join(str(e[k]) for k in ("container", "command", "pid") if k in e)
    if e["event_name"] == "process.exec":
        args = " ".join(e.get("args", [])) or e.get("executable", "")
        return f"{e.get('container', '')} pid {e.get('pid', '')}: {args}"
    if e["event_name"] == "process.exit":
        end = f"signal {e['signal']}" if "signal" in e else f"code {e.get('exit_code', '')}"
        return f"{e.get('container', '')} {e.get('command', '')} pid {e.get('pid', '')} {end}"
    if e["event_name"] == "syscall.error":
        by = f" (fault {e['fault_name']})" if "fault_name" in e else ""
        return (f"{e.get('container', '')} {e.get('command', '')} pid {e.get('pid', '')}: "
                f"{e.get('syscall', '')} {e.get('errno', '')}{by}")  # fmt: skip
    if e["event_name"].startswith("thread."):
        at = " ".join(e[k] for k in ("syscall", "path") if k in e)
        held = f" after {e['duration_ms']:.1f} ms" if "duration_ms" in e else ""
        return (f"{e.get('container', '')} {e.get('command', '')} tid {e.get('tid', '')}: "
                f"{at}{held} (fault {e.get('fault_name', '')})")  # fmt: skip
    if e["event_name"].startswith("threshold."):
        value, limit = e.get("metric_value", "-"), e.get("threshold_value", "")
        rec = e.get("recording_name", "")
        return (f"{e.get('container', '')} {e.get('threshold_name', '')}: {e.get('metric', '')} "
                f"{value} (threshold {limit}, recording {rec})")  # fmt: skip
    return e.get("tcp_state", "")


class Fault(dict):
    _tt: Teletap | None = None

    def __repr__(self) -> str:
        spec = " ".join(
            f"{k}={_json.dumps(v) if isinstance(v, dict) else _cell(v)}"
            for k, v in self.items()
            if k not in ("name", "created", "expires", "status")
        )
        lines = [f"fault {self['name']}: {spec}"]
        for node, st in sorted(self.get("status", {}).items()):
            if not st.get("pods") and not st.get("error"):
                continue
            parts = [f"pods {_cell(st.get('pods'))}"]
            net = st.get("network", {})
            for k in COUNTERS:
                if net.get(k):
                    parts.append(f"{k} {net[k]}")
            for i in net.get("installs", []):
                drops = f" {i['drops']} drops" if i.get("drops") else ""
                parts.append(f"{i['direction']} {i['interface']}: {i['packets']} pkts{drops}")
            for c in st.get("cgroups", []):
                at = f"{c['pod']}/{c['container']} {c['file']}"
                if c.get("device"):
                    on = _cell(c["mountpoints"]) if c.get("mountpoints") else "every disk"
                    at += f" {c['device']} ({on})"
                if c.get("held_by"):
                    parts.append(f"{at} held by {c['held_by']}")
                    continue
                over = " (overwritten)" if c.get("overwritten") else ""
                parts.append(f"{at}={c.get('value', '')!r} was {c.get('original', '')!r}{over}")
            for p in st.get("syscalls", []):
                at = f"{p['pod']}/{p['container']} {p['command']} pid {p['pid']}"
                if p.get("error"):
                    parts.append(f"{at}: ERROR {p['error']}")
                    continue
                ended = " (ended)" if p.get("ended") else ""
                parts.append(f"{at}: {p['failed']} failed, {p['delayed']} delayed{ended}")
            if st.get("error"):
                parts.append(f"ERROR {st['error']}")
            lines.append(f"  {node}: " + " | ".join(parts))
        if len(lines) == 1:
            lines.append("  (disabled)" if self.get("disabled") else "  (no matching pods)")
        return "\n".join(lines)

    def counters(self) -> dict[str, int]:
        """A network fault's matched, connections and answered, summed over the nodes."""
        nets = [st["network"] for st in self.get("status", {}).values() if "network" in st]
        return {k: sum(n[k] for n in nets) for k in COUNTERS} if nets else {}

    def installs(self) -> Table:
        """Where a network fault is installed on all nodes, with its packet counts."""
        rows = [{**i, "node": node} for node, st in self.get("status", {}).items()
                for i in st.get("network", {}).get("installs", [])]  # fmt: skip
        return Table(rows, INSTALL_COLUMNS)

    def cgroups(self) -> Table:
        """The cgroup files a cgroup fault sets (or another fault holds) on all nodes."""
        rows = [{**c, "node": node} for node, st in self.get("status", {}).items()
                for c in st.get("cgroups", [])]  # fmt: skip
        return Table(rows, CGROUP_COLUMNS)

    def syscalls(self) -> Table:
        """The processes a syscall fault traces on all nodes, with the calls failed and delayed."""
        rows = [{**p, "node": node} for node, st in self.get("status", {}).items()
                for p in st.get("syscalls", [])]  # fmt: skip
        return Table(rows, SYSCALL_COLUMNS)

    def errors(self) -> list[str]:
        """Errors reported by nodes, as "node: error", and untraceable processes."""
        out = []
        for n, st in self.get("status", {}).items():
            if st.get("error"):
                out.append(f"{n}: {st['error']}")
            out += [f"{n}: {p['pod']} pid {p['pid']}: {p['error']}"
                    for p in st.get("syscalls", []) if p.get("error")]  # fmt: skip
        return out

    def __enter__(self) -> Fault:
        return self

    def __exit__(self, *exc: Any) -> None:
        if self._tt:
            # Kept so that counters() still answers after the with block.
            final = self._tt.delete(self["name"])
            self.clear()
            self.update(final)


class Recording(dict):
    """A recording on all nodes: its spec and per node its status. Deleted on exit from a with."""

    _tt: Teletap | None = None

    def __repr__(self) -> str:
        spec = " ".join(
            f"{k}={_json.dumps(v) if isinstance(v, (dict, list)) and k != 'pods' else _cell(v)}"
            for k, v in self.items()
            if k not in ("name", "created", "expires", "status")
        )
        lines = [f"recording {self['name']}: {spec}"]
        for node, st in sorted(self.get("status", {}).items()):
            if not st.get("pods") and not st.get("error") and not st.get("crossed"):
                continue
            parts = [f"pods {_cell(st.get('pods'))}", f"samples {st.get('samples', 0)}"]
            if st.get("late"):
                parts.append(f"late {st['late']}")
            if st.get("crossed"):
                parts.append(f"crossed {_cell(st['crossed'])}")
            if st.get("error"):
                parts.append(f"ERROR {st['error']}")
            lines.append(f"  {node}: " + " | ".join(parts))
        if len(lines) == 1:
            lines.append("  (no matching pods)")
        return "\n".join(lines)

    def _query(self, path: str, last_s: float | None, from_: Any, to: Any, pods: Any,
               containers: Any, fields: Any) -> Table:  # fmt: skip
        assert self._tt
        params = _params(last_s=last_s, pods=pods, containers=containers, fields=fields,
                         **{"from": _time_param(from_), "to": _time_param(to)})  # fmt: skip
        url = "/recordings/" + _urlparse.quote(self["name"], safe="") + path
        per_node, errors = self._tt._each("GET", url, params=params, missing_ok=True)
        rows = Table(errors=_error_list(errors))
        for n, rs in per_node:
            for p in rs:
                for c in p["containers"]:
                    row = {k: v for k, v in p.items() if k != "containers"}
                    rows.append({**row, "node": n.name, **c})
        return rows

    def samples(self, last_s: float | None = None, from_: Any = None, to: Any = None,
                pods: Any = None, containers: Any = None, fields: Any = None) -> Table:  # fmt: skip
        """Samples per container in time order, as stats() rows.

        The window is last_s or from_/to (datetime or RFC 3339)."""
        rows = self._query("/samples", last_s, from_, to, pods, containers, fields)
        return Table(
            sorted(rows, key=lambda r: (r["time"], r["pod"], r["container"])),
            SAMPLE_COLUMNS,
            rows.errors,
        )

    def summary(self, last_s: float | None = None, from_: Any = None, to: Any = None,
                pods: Any = None, containers: Any = None, fields: Any = None) -> Table:  # fmt: skip
        """Per container over the window: gauges as {min, avg, max, p95, last}, counters {delta}."""
        rows = self._query("/summary", last_s, from_, to, pods, containers, fields)
        rows_by_pod = sorted(rows, key=lambda r: (r["pod"], r["container"]))
        return Table(rows_by_pod, SUMMARY_COLUMNS, rows.errors)

    def refresh(self) -> Recording:
        """The recording as it is now."""
        assert self._tt
        return self._tt.recording(self["name"])

    def delete(self) -> Recording:
        assert self._tt
        return self._tt.delete_recording(self["name"])

    def __enter__(self) -> Recording:
        return self

    def __exit__(self, *exc: Any) -> None:
        if self._tt:
            with _contextlib.suppress(TeletapError):
                self.delete()


def compare(before: Table, after: Table, fields: Any = None, by_pod: bool | None = None) -> Table:
    """Compare two summaries per container: gauges by avg, cumulative fields as a rate per s.

    Rows match by container name, and also by pod when both sides have the same pods (by_pod None),
    so that runs in pods of another name, as after a redeploy, compare."""

    def leaves(row: dict) -> dict[str, float]:
        secs = max(_seconds(row["to"]) - _seconds(row["from"]), 1e-9)
        out: dict[str, float] = {}

        def walk(v: Any, path: str) -> None:
            if isinstance(v, dict) and "avg" in v:
                out[path] = v["avg"]
            elif isinstance(v, dict) and "delta" in v:
                out[path + "_per_s"] = round(v["delta"] / secs, 4)
            elif isinstance(v, dict):
                for k, x in v.items():
                    walk(x, f"{path}.{k}" if path else k)

        for k in ("cpu", "memory", "paging", "pressure", "pids", "disk", "network", "perf"):
            walk(row.get(k), k)
        return out

    want = _as_list(fields)
    if by_pod is None:
        by_pod = {r["pod"] for r in before} == {r["pod"] for r in after}

    def key(r: dict) -> tuple:
        return (r["pod"], r["container"]) if by_pod else (r["container"],)

    old = {key(r): leaves(r) for r in before}
    if not by_pod and len(old) < len(before):
        raise TeletapError("several pods have the same container name: compare one pod per side")
    rows = []
    for r in after:
        a = old.get(key(r))
        if a is None:
            continue
        b = leaves(r)
        # A counter missing on one side, such as a drop reason first seen in a fault, was 0 there.
        for field in set(a) ^ set(b):
            if field.endswith("_per_s"):
                a.setdefault(field, 0)
                b.setdefault(field, 0)
        for field, v in sorted(b.items()):
            if field not in a or (want and not any(field.startswith(w) for w in want)):
                continue
            change = None if a[field] == 0 else round(100 * (v - a[field]) / abs(a[field]), 1)
            if not want and (change is None or abs(change) < 10) and not (a[field] == 0 and v):
                continue
            rows.append({"pod": r["pod"], "container": r["container"], "field": field,
                         "before": a[field], "after": v, "change_pct": change})  # fmt: skip
    return Table(rows, COMPARE_COLUMNS)


def _seconds(t: str) -> float:
    import datetime as _dt

    return _dt.datetime.fromisoformat(t.replace("Z", "+00:00")).timestamp()


def _time_param(t: Any) -> Any:
    if t is None or isinstance(t, str):
        return t
    if isinstance(t, (int, float)):
        import datetime as _dt

        t = _dt.datetime.fromtimestamp(t, _dt.UTC)
    return t.isoformat()


class _PerNode(list):
    """Items merged over the nodes. errors has "node: error" for each node that failed."""

    _empty = "(none)"

    def __init__(self, items: Any = (), errors: Any = ()):
        super().__init__(items)
        self.errors: list[str] = list(errors)

    def __repr__(self) -> str:
        items = list(map(repr, self)) or [self._empty]
        return "\n".join([*items, *(f"ERROR {e}" for e in self.errors)])


class Faults(_PerNode):
    _empty = "(no faults)"


class Recordings(_PerNode):
    _empty = "(no recordings)"


_P = TypeVar("_P", bound=_PerNode)


def _error_list(errors: dict[str, str]) -> list[str]:
    return [f"{node}: {e}" for node, e in errors.items()]


def _all_nodes(result: _P) -> _P:
    """Returns result, or raises if a node failed: for calls that must take effect everywhere."""
    if result.errors:
        raise TeletapError(", ".join(result.errors))
    return result


def fault_spec(name: str, pods: Any = None, peers: Any = None, *, ports: Any = None,
               containers: Any = None, processes: Any = None, direction: str | None = None,
               ttl_s: float | None = None, disabled: bool = False, reject: bool = False,
               dns_answer: str | None = None, close: str | None = None,
               redirect: str | None = None, syscall: dict | None = None,
               **params: Any) -> dict:  # fmt: skip
    netem = {k: params.pop(k) for k in NETEM_KEYS if k in params}
    match = {k: params.pop(k) for k in MATCH_KEYS if k in params}
    cgroup = {k: params.pop(k) for k in CGROUP_KEYS if k in params}
    if params:
        raise TeletapError(f"unknown fault parameters: {sorted(params)}")
    for k in ("tcp_flags", "dns_names"):
        if k in match:
            match[k] = _as_list(match[k])
    action: dict[str, Any] = {}
    if netem:
        action["netem"] = netem
    if reject:
        action["reject"] = True
    if dns_answer:
        action["dns_answer"] = dns_answer
    if close:
        action["close"] = close
    if redirect:
        action["redirect"] = redirect
    if cgroup:
        action["cgroup"] = cgroup
    if syscall:
        action["syscall"] = syscall
    spec = {"name": name, "pods": _as_list(pods), "peers": _as_list(peers),
            "ports": _as_list(ports), "containers": _as_list(containers),
            "processes": _as_list(processes),
            "direction": direction, "match": match or None,
            "action": action, "disabled": disabled, "ttl_s": ttl_s}  # fmt: skip
    return {k: v for k, v in spec.items() if v not in (None, False, [])}


def _spec(f: dict) -> dict:
    f = {k: v for k, v in f.items() if k not in ("created", "expires", "status")}
    return f if "action" in f else fault_spec(**f)


class Node:
    """The daemon of one node. forward starts a port-forward to it, again whenever it is lost."""

    def __init__(
        self,
        name: str,
        url: str | None = None,
        forward: Callable[[str], tuple[str, _subprocess.Popen]] | None = None,
    ):
        self.name, self.url = name, url.rstrip("/") if url else None
        self.proc: _subprocess.Popen | None = None
        self._forward, self._lock = forward, _threading.Lock()
        self._error, self._retry_at = "not connected", 0.0

    def __repr__(self) -> str:
        return f"<Node {self.name} {self.url or 'down: ' + self._error}>"

    def connect(self, lost: str | None = None) -> str:
        """Returns the URL of a port-forward other than the lost one, which it replaces.

        Raises when the node cannot be reached, for a while without trying again."""
        with self._lock:
            if self._forward is None:
                return self.url or ""
            if self.url and self.url != lost:
                return self.url
            self.close()
            start = _time.monotonic()
            if start < self._retry_at:
                raise _ConnectionLost(f"{self.name}: {self._error}")
            try:
                self.url, self.proc = self._forward(self.name)
            except TeletapError as e:
                # Waiting for a dead node takes long: do not let every call pay for it.
                now = _time.monotonic()
                self._error, self._retry_at = str(e), now + 2 * (now - start)
                raise _ConnectionLost(f"{self.name}: {e}") from None
            return self.url

    def _retry(self, call: Callable[[str], Any]) -> Any:
        url = self.url or self.connect()
        try:
            return call(url)
        except _ConnectionLost:
            return call(self.connect(url))

    def open(self, method: str, path: str, body: Any = None, params: Any = None,
             timeout: float | None = 30, headers: dict | None = None) -> Any:  # fmt: skip
        return self._retry(
            lambda url: self._open(url, method, path, body, params, timeout, headers)
        )

    def json(self, method: str, path: str, body: Any = None, params: Any = None,
             timeout: float = 30) -> Any:  # fmt: skip
        def call(url: str) -> Any:
            try:
                with self._open(url, method, path, body, params, timeout) as resp:
                    return _json.load(resp)
            except TimeoutError:
                raise TeletapError(f"{self.name}: {method} {path}: timed out") from None
            except (_httpclient.HTTPException, ConnectionError) as e:
                raise _ConnectionLost(f"{self.name}: {e}") from None

        return self._retry(call)

    def _open(self, url: str, method: str, path: str, body: Any, params: Any,
              timeout: float | None, headers: dict | None = None) -> Any:  # fmt: skip
        url += path
        if params:
            url += "?" + _urlparse.urlencode([(k, v) for k, v in params if v is not None])
        data, ctype = body, "application/octet-stream"
        if body is not None and not isinstance(body, bytes):
            data, ctype = _json.dumps(body).encode(), "application/json"
        req = _urlrequest.Request(url, data=data, method=method)
        if data is not None:
            req.add_header("Content-Type", ctype)
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        try:
            return _urlrequest.urlopen(req, timeout=timeout)
        except _urlerror.HTTPError as e:
            msg = e.read().decode(errors="replace")
            with _contextlib.suppress(ValueError, KeyError):
                msg = _json.loads(msg)["error"]
            raise TeletapError(f"{self.name}: {method} {path}: {msg}", e.code) from None
        except TimeoutError:
            raise TeletapError(f"{self.name}: {method} {path}: timed out") from None
        except (_urlerror.URLError, _httpclient.HTTPException, ConnectionError) as e:
            raise _ConnectionLost(f"{self.name}: {e}") from None

    def close(self) -> None:
        if self.proc:
            _stop_forward(self.proc)
            # Another node's port-forward may get the port.
            self.proc = self.url = None


_FORWARD = """"$@" >/dev/null 2>&1 &
k=$!
read _
kill $k 2>/dev/null
"""


def _stop_forward(proc: _subprocess.Popen) -> None:
    with _contextlib.suppress(OSError):
        proc.stdin.close()  # type: ignore[union-attr]
    proc.wait()


class Teletap:
    def __init__(self, context: str | None = None, nodes: list[str] | None = None,
                 urls: list[str] | None = None, namespace: str = "teletap",
                 selector: str = "app=teletap", port: int = 9050):  # fmt: skip
        self.context, self.only, self.urls, self.namespace = context, nodes, urls, namespace
        self.selector, self.port = selector, port
        self.nodes: list[Node] = []
        self._streams: list[_Stream] = []
        self._connect()

    def __repr__(self) -> str:
        nodes = [n.name if n.url else f"{n.name} (down)" for n in self.nodes]
        return f"<Teletap {self.context or '(current context)'}: {nodes}>"

    def close(self) -> None:
        """Stops the running event streams and captures of this Teletap, and the port-forwards."""
        for s in self._streams:
            s._stop()
        self._streams = []
        self._close_nodes()

    def _close_nodes(self) -> None:
        for n in self.nodes:
            n.close()
        self.nodes = []

    def _track(self, stream: _S) -> _S:
        self._streams = [s for s in self._streams if s.running] + [stream]
        return stream

    def __enter__(self) -> Teletap:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def _kubectl(self) -> list[str]:
        return ["kubectl", *(["--context", self.context] if self.context else []),
                "-n", self.namespace]  # fmt: skip

    def _running(self, *args: str) -> list[tuple[str, str]]:
        """The node and name of each running teletap pod, narrowed by kubectl args."""
        out = _subprocess.run([*self._kubectl(), "get", "pods", "-l", self.selector, "-o", "json",
                               *args], capture_output=True, text=True)  # fmt: skip
        if out.returncode != 0:
            raise TeletapError(f"kubectl get pods: {out.stderr.strip()}")
        return sorted(
            (p["spec"].get("nodeName", "?"), p["metadata"]["name"])
            for p in _json.loads(out.stdout)["items"]
            if p["status"].get("phase") == "Running" and not p["metadata"].get("deletionTimestamp")
        )

    def _connect(self) -> None:
        if self.urls:
            self.nodes = [Node(u, u) for u in self.urls]
            return
        names = sorted({node for node, _ in self._running()})
        if self.only:
            names = [n for n in names if n in self.only]
        if not names:
            raise TeletapError(
                f"no running pods with labels {self.selector!r} in namespace {self.namespace!r}"
            )
        self.nodes = [Node(n, forward=self._forward) for n in names]

        def connect(n: Node) -> TeletapError | None:
            try:
                n.connect()
            except TeletapError as e:
                return e
            return None

        with _futures.ThreadPoolExecutor(len(self.nodes)) as ex:
            errors = list(ex.map(connect, self.nodes))
        # The nodes that are down report it in every call.
        if all(errors):
            raise TeletapError(", ".join(map(str, errors)))

    def _forward(self, node: str) -> tuple[str, _subprocess.Popen]:
        """Starts a port-forward to the teletap pod now on node. Returns its URL and process."""
        pods = self._running(f"--field-selector=spec.nodeName={node}")
        if not pods:
            raise TeletapError("no running teletap pod on this node")
        with _socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        cmd = [*self._kubectl(), "port-forward", f"pod/{pods[0][1]}", f"{port}:{self.port}"]
        proc = _subprocess.Popen(["sh", "-c", _FORWARD, "sh", *cmd], stdin=_subprocess.PIPE)
        try:
            _wait_port(port)
        except TeletapError:
            _stop_forward(proc)
            raise
        return f"http://127.0.0.1:{port}", proc

    def _each(self, method: str, path: str, body: Any = None, params: Any = None,
              missing_ok: bool = False,
              timeout: float = 30) -> tuple[list[tuple[Node, Any]], dict[str, str]]:  # fmt: skip
        """Calls every node. Returns the answers, and the errors by name of the nodes that failed.

        Raises if no node answers. With missing_ok, a node answering 404 is left out."""

        def call(n: Node) -> Any:
            try:
                return n.json(method, path, body, params, timeout)
            except TeletapError as e:
                return e

        with _futures.ThreadPoolExecutor(len(self.nodes)) as ex:
            answers = list(zip(self.nodes, ex.map(call, self.nodes), strict=True))
        found = [(n, a) for n, a in answers if not isinstance(a, TeletapError)]
        failed = [(n, a) for n, a in answers if isinstance(a, TeletapError)]
        if missing_ok:
            failed = [(n, e) for n, e in failed if e.status != 404]
        errors = {n.name: str(e).removeprefix(f"{n.name}: ") for n, e in failed}
        if not found:
            if not failed:
                raise TeletapError(f"{path}: not found", 404)
            # Nodes refusing a request for the same reason make one message.
            by_text = {text: f"{node}: {text}" for node, text in reversed(errors.items())}
            status = next((e.status for _, e in failed if e.status), None)
            raise TeletapError(", ".join(reversed(by_text.values())), status)
        return found, errors

    def _one(self, method: str, path: str, body: Any = None, params: Any = None) -> Any:
        """Calls the first node that can be reached, for what every node knows."""
        errors = []
        for n in self.nodes:
            try:
                return n.json(method, path, body, params)
            except TeletapError as e:
                if e.status is not None:
                    raise
                errors.append(str(e))
        raise TeletapError(", ".join(errors))

    def _rows(self, method: str, path: str, body: Any = None, params: Any = None,
              timeout: float = 30) -> Table:  # fmt: skip
        per_node, errors = self._each(method, path, body, params, timeout=timeout)
        rows = (dict(r, node=n.name) for n, rs in per_node for r in rs)
        return Table(rows, errors=_error_list(errors))

    def _faults(self, per_node: Any, errors: dict[str, str]) -> Faults:
        return Faults(self._merge(Fault, per_node, errors), _error_list(errors))

    def _merge(self, kind: Any, per_node: Any, errors: dict[str, str]) -> list:
        """One item per name, with the status of each node, or its error if the node failed."""
        merged: dict[str, Any] = {}
        for node, items in per_node:
            for i in items:
                status = i.pop("status")
                m = merged.setdefault(i["name"], kind({**i, "status": {}}))
                m._tt = self
                m["status"][node.name] = status
        for m in merged.values():
            m["status"].update({node: {"error": e} for node, e in errors.items()})
        return list(merged.values())

    @staticmethod
    def _check(faults: Faults) -> Faults:
        errors = faults.errors + [f"{f['name']} on {e}" for f in faults for e in f.errors()
                                  if e not in faults.errors]  # fmt: skip
        if errors:
            raise TeletapError(", ".join(errors))
        return faults

    def info(self) -> Table:
        per_node, errors = self._each("GET", "/")
        return Table((r for _, r in per_node), INFO_COLUMNS, _error_list(errors))

    def pods(self, pods: Any = None) -> Table:
        rows = self._rows("GET", "/pods", params=_params(pods=pods))
        return Table(sorted(rows, key=lambda p: (p["namespace"], p["name"])), POD_COLUMNS,
                     rows.errors)  # fmt: skip

    def services(self, services: Any = None) -> Table:
        rows = self._one("GET", "/services", params=_params(services=services))
        return Table(rows, SERVICE_COLUMNS)

    def ip_names(self) -> dict[str, str]:
        """Map pod IPs and Service ClusterIPs to namespace/name."""
        names: dict[str, str] = {}
        for p in self._rows("GET", "/pods"):
            if p.get("host_network"):
                continue
            ref = f"{p['namespace']}/{p['name']}"
            for ip in p.get("ips", []):
                names[ip] = ref
        with _contextlib.suppress(TeletapError):
            for s in self._one("GET", "/services"):
                ref = f"{s['namespace']}/{s['name']}"
                for ip in s.get("cluster_ips", []):
                    names[ip] = ref
        return names

    def faults(self) -> Faults:
        return self._faults(*self._each("GET", "/faults"))

    def get(self, name: str) -> Fault:
        faults = self.faults()
        for f in faults:
            if f["name"] == name:
                return f
        raise TeletapError(", ".join([f"fault {name!r} not found", *faults.errors]))

    def set(self, name: str, pods: Any, peers: Any = None, *, check: bool = True,
            **params: Any) -> Fault:  # fmt: skip
        spec = fault_spec(name, pods, peers, **params)
        path = "/faults/" + _urlparse.quote(name, safe="")
        per_node, errors = self._each("PUT", path, spec)
        faults = self._faults([(n, [f]) for n, f in per_node], errors)
        return (self._check(faults) if check else faults)[0]

    def apply(self, faults: list[dict], check: bool = True) -> Faults:
        specs = [_spec(f) for f in faults]
        merged = self._faults(*self._each("PUT", "/faults", specs))
        return self._check(merged) if check else merged

    def delete(self, name: str) -> Fault:
        path = "/faults/" + _urlparse.quote(name, safe="")
        per_node, errors = self._each("DELETE", path, missing_ok=True)
        return _all_nodes(self._faults([(n, [f]) for n, f in per_node], errors))[0]

    def clear(self) -> Faults:
        return _all_nodes(self._faults(*self._each("DELETE", "/faults")))

    @_contextlib.contextmanager
    def scenario(self, *faults: dict) -> Iterator[Faults]:
        previous = [_spec(f) for f in self.faults()]
        try:
            yield self.apply(list(faults))
        finally:
            _all_nodes(self.apply(previous, check=False))

    def _recordings(self, per_node: Any, errors: dict[str, str]) -> Recordings:
        return Recordings(self._merge(Recording, per_node, errors), _error_list(errors))

    def _recording(self, method: str, name: str, spec: dict | None = None) -> Recordings:
        path = "/recordings/" + _urlparse.quote(name, safe="")
        per_node, errors = self._each(method, path, spec, missing_ok=method != "PUT")
        return self._recordings([(n, [r]) for n, r in per_node], errors)

    def record(self, name: str, pods: Any, containers: Any = None, *, interval_s: float = 1,
               ttl_s: float | None = None, processes: Any = None, smaps: str | None = None,
               threads: Any = None, mountpoints: Any = None, files: Any = None,
               perf: bool = False, thresholds: list[dict] | None = None) -> Recording:  # fmt: skip
        """Start (or replace) sampling stats every interval_s on every node.

        thresholds: [dict(name, metric, above|below, for_s)]."""
        spec = {"name": name, "pods": _as_list(pods), "containers": _as_list(containers),
                "interval_s": interval_s, "ttl_s": ttl_s, "processes": _as_list(processes),
                "smaps": smaps, "threads": _as_list(threads), "mountpoints": _as_list(mountpoints),
                "files": _as_list(files), "perf": perf or None,
                "thresholds": thresholds}  # fmt: skip
        spec = {k: v for k, v in spec.items() if v not in (None, [])}
        return _all_nodes(self._recording("PUT", name, spec))[0]

    def recordings(self) -> Recordings:
        return self._recordings(*self._each("GET", "/recordings"))

    def recording(self, name: str) -> Recording:
        return self._recording("GET", name)[0]

    def delete_recording(self, name: str) -> Recording:
        return _all_nodes(self._recording("DELETE", name))[0]

    def clear_recordings(self) -> Recordings:
        return _all_nodes(self._recordings(*self._each("DELETE", "/recordings")))

    def kill(self, pods: Any, peers: Any = None, ports: Any = None, fin: bool = False) -> Table:
        body = {"pods": _as_list(pods), "peers": _as_list(peers), "ports": _as_list(ports)}
        if fin:
            body["fin"] = True
        rows = self._rows("POST", "/kill", body)
        return Table(rows, KILL_COLUMNS, rows.errors)

    def sockets(self, pods: Any = None, peers: Any = None, ports: Any = None,
                proto: str | None = None, states: Any = None,
                resolve: bool = True) -> Table:  # fmt: skip
        params = _params(pods=pods, peers=peers, ports=ports, proto=proto, states=states)
        rows = self._rows("GET", "/sockets", params=params)
        if resolve and rows:
            names = self.ip_names()
            for r in rows:
                rip = (r.get("remote") or {}).get("ip")
                if rip and rip in names:
                    r["remote_name"] = names[rip]
        return Table(sorted(rows, key=lambda r: (r["pod"], r["pid"], r["fd"])), SOCKET_COLUMNS,
                     rows.errors)  # fmt: skip

    def conntrack(self, pods: Any = None, peers: Any = None, ports: Any = None,
                  flush: bool = False, resolve: bool = True) -> Table:  # fmt: skip
        params = _params(pods=pods, peers=peers, ports=ports)
        method = "DELETE" if flush else "GET"
        rows = self._rows(method, "/conntrack", params=params)
        if resolve and rows:
            names = self.ip_names()
            for r in rows:
                dip = (r.get("original") or {}).get("dst", {}).get("ip")
                if dip and dip in names:
                    r["dst_name"] = names[dip]
                nip = (r.get("dnat") or {}).get("ip")
                if nip and nip in names:
                    r["dnat_name"] = names[nip]
        return Table(rows, CONNTRACK_COLUMNS, rows.errors)

    def stats(self, pods: Any = None, containers: Any = None, *, window_s: float = 1,
              processes: Any = None, smaps: str | None = None, threads: Any = None,
              mountpoints: Any = None, files: Any = None, perf: bool = False,
              fields: Any = None) -> Table:  # fmt: skip
        """Resource stats per container over window_s (0 = one read, no rates).

        cpu, memory, pressure, pids, disk, network; perf: instructions and cycles."""
        params = _params(pods=pods, containers=containers, window_s=window_s, processes=processes,
                         smaps=smaps, threads=threads, mountpoints=mountpoints, files=files,
                         perf="true" if perf else None, fields=fields)  # fmt: skip
        rows = []
        per_pod = self._rows("GET", "/stats", params=params, timeout=window_s + 30)
        for p in per_pod:
            for c in p["containers"]:
                row = {"pod": p["pod"], "node": p["node"], "time": p["time"],
                       "window_s": p["window_s"], **c}  # fmt: skip
                if "network" in p:
                    row["network"] = p["network"]
                rows.append(row)
        cols = STATS_COLUMNS
        if mountpoints:
            cols = (*cols[:-1], ("FILESYSTEMS", _filesystems), cols[-1])
        if perf:
            cols = (*cols[:-1], *PERF_COLUMNS, cols[-1])
        rows.sort(key=lambda r: (r["pod"], r["container"]))
        return Table(rows, cols, per_pod.errors)

    def wait_running(self, pods: Any, containers: Any = None, timeout: float = 30) -> None:
        """Waits until teletap sees the named containers (or any container) of the pods running.

        Stats and container faults skip a container until teletap has seen it start, a moment after
        Kubernetes may call the pod Ready. Raises TeletapError after timeout seconds."""
        deadline = _time.monotonic() + timeout
        # Subscribed before the check, so a start between the two is not missed.
        events = self.events(pods, containers=containers, event_names="container.start")
        try:
            seen = {r["container"] for r in self.stats(pods, containers, window_s=0, fields="pids")}
            want = set(_as_list(containers))
            missing = want - seen if want else ({None} if not seen else set())
            for name in missing:
                match = {"container": name} if name else {}
                left = max(0, deadline - _time.monotonic())
                if not events.wait(event_name="container.start", timeout=left, **match):
                    raise TeletapError(
                        f"{name or 'no container'} of {pods} not running after {timeout} s"
                    )
        finally:
            events.stop()

    def profile(self, pods: Any = None, containers: Any = None, *, duration_s: float = 5,
                processes: Any = None, frequency_hz: int | None = None,
                top: int | None = None) -> Table:  # fmt: skip
        """CPU profile per process over duration_s, all nodes at once.

        Each row has functions and stacks, the hottest first, as Tables."""
        params = _params(pods=pods, containers=containers, duration_s=duration_s,
                         processes=processes, frequency_hz=frequency_hz, top=top)  # fmt: skip
        rows = []
        per_pod = self._rows("GET", "/profile", params=params, timeout=duration_s + 30)
        for p in per_pod:
            for c in p["containers"]:
                for proc in c.get("processes", []):
                    rows.append({"pod": p["pod"], "node": p["node"], "container": c["container"],
                                 "time": p["time"], "duration_s": p["duration_s"],
                                 "lost": p["lost"], **proc,
                                 "functions": Table(proc["functions"], FUNCTION_COLUMNS),
                                 "stacks": Table(proc["stacks"], STACK_COLUMNS)})  # fmt: skip
        rows.sort(key=lambda r: (r["pod"], r["container"], -r["samples"]))
        return Table(rows, PROFILE_COLUMNS, per_pod.errors)

    def events(self, pods: Any = None, peers: Any = None, ports: Any = None,
               event_names: Any = None, duration_s: float = 0, containers: Any = None,
               syscalls: Any = None, errnos: Any = None,
               resolve: bool = True) -> Events:  # fmt: skip
        params = _params(pods=pods, containers=containers, peers=peers, ports=ports,
                         event_names=event_names, syscalls=syscalls, errnos=errnos,
                         duration_s=duration_s)  # fmt: skip
        names = self.ip_names() if resolve else {}
        return self._track(Events(self.nodes, params, names))

    def _find_pod(self, pod: str) -> tuple[Node, dict]:
        """The one pod that pod selects over all nodes, and its node."""
        rows = self.pods(pod)
        if not rows:
            missing = f"no pod matching {pod!r} on any node"
            raise TeletapError(", ".join([missing, *rows.errors]), None if rows.errors else 404)
        if len(rows) > 1:
            names = [f"{p['namespace']}/{p['name']}" for p in rows]
            raise TeletapError(f"{pod!r} matches {len(rows)} pods: {names}")
        for e in rows.errors:
            print(f"teletap_driver: {pod!r} may match more pods: {e}", file=_sys.stderr)
        return next(n for n in self.nodes if n.name == rows[0]["node"]), rows[0]

    def _pod_file(self, pod: str, container: str | None) -> tuple[Node, str]:
        """The node of the one pod that pod selects, and the URL path of its container's files."""
        node, p = self._find_pod(pod)
        names = [c["name"] for c in p["containers"]]
        if container is None:
            if len(names) != 1:
                raise TeletapError(f"{pod!r} has several containers, give one: {names}")
            container = names[0]
        q = _urlparse.quote
        return node, f"/pods/{q(p['namespace'])}/{q(p['name'])}/containers/{q(container)}/files"

    def _file(self, method: str, pod: str, path: str, container: str | None, body: Any = None,
              headers: dict | None = None, **params: Any) -> Any:  # fmt: skip
        if not path.startswith("/"):
            raise TeletapError(f"path {path!r}: want an absolute path")
        node, url = self._pod_file(pod, container)
        q = _params(path=path, **params)
        return node.open(method, url, body, q, timeout=300, headers=headers)

    def _file_row(self, method: str, pod: str, path: str, container: str | None,
                  body: Any = None, headers: dict | None = None,
                  **params: Any) -> Table:  # fmt: skip
        with self._file(method, pod, path, container, body, headers, **params) as resp:
            return Table([_json.load(resp)], FILE_COLUMNS)

    def files(self, pod: str, path: str = "/", *, container: str | None = None,
              follow: bool = True) -> Table:  # fmt: skip
        """Lists directory path in a container of one pod, or describes the file at path.

        Works in containers without a shell or ls. container is needed if the pod has several.
        follow=False describes a symlink at path itself."""
        accept = {"Accept": "application/json"}
        follow_param = None if follow else "false"
        with self._file("GET", pod, path, container, headers=accept, follow=follow_param) as resp:
            e = _json.load(resp)
        return Table(e.get("entries", [e]), FILE_COLUMNS)

    def read_file(self, pod: str, path: str, *, container: str | None = None) -> bytes:
        """Returns the content of regular file path in a container of one pod."""
        accept = {"Accept": "application/octet-stream"}
        with self._file("GET", pod, path, container, headers=accept) as resp:
            return resp.read()

    def write_file(self, pod: str, path: str, data: bytes | str, *, container: str | None = None,
                   mode: int | None = None, uid: int | None = None,
                   gid: int | None = None) -> Table:  # fmt: skip
        """Writes data to file path in a container of one pod, creating missing directories.

        A new file gets mode (default 0o644) and owner uid:gid (default root); an existing file
        keeps its own unless they are given."""
        if isinstance(data, str):
            data = data.encode()
        return self._file_row("PUT", pod, path, container, data, type="file",
                              **_file_attrs(mode, uid, gid))  # fmt: skip

    def mkdir(self, pod: str, path: str, *, container: str | None = None, mode: int | None = None,
              uid: int | None = None, gid: int | None = None) -> Table:  # fmt: skip
        """Creates directory path with its parents, like mkdir -p. An existing one is fine."""
        return self._file_row("PUT", pod, path, container, type="directory",
                              **_file_attrs(mode, uid, gid))  # fmt: skip

    def symlink(self, pod: str, path: str, target: str, *, container: str | None = None,
                uid: int | None = None, gid: int | None = None) -> Table:  # fmt: skip
        """Creates symlink path pointing to target, replacing a file or symlink there."""
        return self._file_row("PUT", pod, path, container, target=target,
                              **_file_attrs(None, uid, gid))  # fmt: skip

    def chmod(self, pod: str, path: str, mode: int, *, container: str | None = None,
              recursive: bool = False) -> Table:  # fmt: skip
        """Sets the mode of path, such as 0o640. A symlink at path is not followed."""
        return self._patch(pod, path, container, recursive, {"mode": f"{mode:04o}"})

    def chown(self, pod: str, path: str, uid: int | None = None, gid: int | None = None, *,
              container: str | None = None, recursive: bool = False) -> Table:  # fmt: skip
        """Sets the owner of path, IDs as seen in the container. A symlink is not followed."""
        body = {k: v for k, v in (("uid", uid), ("gid", gid)) if v is not None}
        return self._patch(pod, path, container, recursive, body)

    def _patch(self, pod: str, path: str, container: str | None, recursive: bool,
               body: dict) -> Table:  # fmt: skip
        return self._file_row("PATCH", pod, path, container, body,
                              recursive="true" if recursive else None)  # fmt: skip

    def move(self, pod: str, path: str, to: str, *, container: str | None = None) -> Table:
        """Renames path to to in a container, like mv on one filesystem."""
        return self._patch(pod, path, container, False, {"path": to})

    def remove(self, pod: str, path: str, *, container: str | None = None,
               recursive: bool = False) -> Table:  # fmt: skip
        """Removes a file, symlink or empty directory; with recursive, a directory tree.

        Returns what was removed."""
        return self._file_row("DELETE", pod, path, container,
                              recursive="true" if recursive else None)  # fmt: skip

    def copy_from(self, pod: str, path: str, dest: str, *, container: str | None = None) -> str:
        """Copies file or directory path from a container of one pod to local path dest.

        A file goes to dest, or into dest if it is a directory. The entries of a directory go into
        directory dest, which is created. Returns the local path written."""
        with self._file("GET", pod, path, container) as resp:
            if resp.headers.get("Content-Type") == "application/x-tar":
                _os.makedirs(dest, exist_ok=True)
                with _tarfile.open(fileobj=resp, mode="r|") as tar:
                    tar.extractall(dest, filter="tar")
                return dest
            if _os.path.isdir(dest):
                dest = _os.path.join(dest, _os.path.basename(path.rstrip("/")))
            with open(dest, "wb") as f:
                while chunk := resp.read1(1 << 16):
                    f.write(chunk)
            return dest

    def copy_to(self, pod: str, src: str, path: str, *, container: str | None = None,
                mode: int | None = None, uid: int | None = None,
                gid: int | None = None) -> Table:  # fmt: skip
        """Copies local file or directory src to path in a container of one pod.

        A file is written as in write_file. The entries of a directory go into directory path,
        with their local modes and owner uid:gid (default root); mode is then for path itself."""
        if not _os.path.isdir(src):
            with open(src, "rb") as f:
                data = f.read()
            return self.write_file(pod, path, data, container=container, mode=mode, uid=uid,
                                   gid=gid)  # fmt: skip
        buf = _io.BytesIO()
        with _tarfile.open(fileobj=buf, mode="w", format=_tarfile.PAX_FORMAT) as tar:
            for name in sorted(_os.listdir(src)):
                tar.add(_os.path.join(src, name), arcname=name)
        tar_type = {"Content-Type": "application/x-tar"}
        return self._file_row("PUT", pod, path, container, buf.getvalue(), tar_type,
                              **_file_attrs(mode, uid, gid))  # fmt: skip

    def pcap(self, pod: str, path: str, peers: Any = None, ports: Any = None,
             proto: str | None = None, duration_s: float = 60, count: int | None = None,
             format: str = "pcapng", snaplen: int | None = None,
             tls_keys: bool = False) -> Capture:  # fmt: skip
        """Captures the packets of one pod to local file path in the background.

        Raises if pod selects no pod, or several on any nodes."""
        node, _ = self._find_pod(pod)
        params = _params(pod=pod, peers=peers, ports=ports, proto=proto, duration_s=duration_s,
                         count=count, format=format, snaplen=snaplen,
                         tls_keys="true" if tls_keys else None)  # fmt: skip
        # Two writers would interleave their blocks in one file.
        real = _os.path.realpath(path)
        old = _captures.get(real)
        if old is not None and old.running:
            print(f"teletap_driver: stopping {old!r}", file=_sys.stderr)
            old.stop()
        cap = _captures[real] = self._track(Capture(node, pod, path, params))
        return cap


def _wait_port(port: int, timeout: float = 15) -> None:
    deadline = _time.monotonic() + timeout
    while _time.monotonic() < deadline:
        with _contextlib.suppress(OSError), _socket.create_connection(("127.0.0.1", port), 0.5):
            return
        _time.sleep(0.1)
    raise TeletapError("port-forward to teletap did not come up")


def _feature(info: dict, name: str) -> str:
    f = info["features"]
    return "yes" if f.get(name) else f"no: {f.get(name + '_error', '')}"


def _file_attrs(mode: int | None, uid: int | None, gid: int | None) -> dict[str, Any]:
    return {"mode": None if mode is None else f"{mode:04o}", "uid": uid, "gid": gid}


def _params(**kw: Any) -> list[tuple[str, Any]]:
    return [(k, v) for k, vs in kw.items() for v in _as_list(vs)]


def _as_list(v: Any) -> list:
    if v is None:
        return []
    return list(v) if isinstance(v, (list, tuple)) else [v]


_S = TypeVar("_S", bound="_Stream")


class _Stream:
    def __init__(self) -> None:
        self._lock = _threading.Lock()
        self._resps: list[Any] = []
        self._threads: list[_threading.Thread] = []
        self._stopped = False
        self.errors: list[str] = []

    def _start(self, target: Callable[..., None], *args: Any) -> None:
        t = _threading.Thread(target=self._run, args=(target, *args), daemon=True)
        self._threads.append(t)
        t.start()

    def _run(self, target: Callable[..., None], *args: Any) -> None:
        try:
            target(*args)
        except Exception as e:  # noqa: BLE001
            if not self._stopped:
                self.errors.append(str(e))

    def stop(self) -> Any:
        raise NotImplementedError

    def __enter__(self: _S) -> _S:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.stop()

    def _keep(self, resp: Any) -> Any:
        with self._lock:
            if self._stopped:
                resp.close()
            self._resps.append(resp)
        return resp

    @property
    def running(self) -> bool:
        return any(t.is_alive() for t in self._threads)

    def _stop(self) -> None:
        with self._lock:
            self._stopped = True
            resps = list(self._resps)
        for r in resps:
            with _contextlib.suppress(Exception):
                r.fp.raw._sock.shutdown(_socket.SHUT_RDWR)
            with _contextlib.suppress(Exception):
                r.close()
        for t in self._threads:
            t.join(2)


class Events(_Stream):
    """Events collected in the background from all nodes. ev.items has them all."""

    def __init__(
        self, nodes: list[Node], params: list, names: dict[str, str] | None = None
    ) -> None:
        super().__init__()
        self.items = Table(columns=EVENT_COLUMNS)
        self._names = names or {}
        self._cond = _threading.Condition(self._lock)
        self._open = 0
        for n in nodes:
            self._start(self._read, n, params)
        # A node subscribes before it answers: once all streams are open, no event is missed.
        deadline = _time.monotonic() + 10
        with self._cond:
            while _time.monotonic() < deadline:
                ended = sum(not t.is_alive() for t in self._threads)
                if self._open + ended >= len(nodes):
                    break
                self._cond.wait(0.1)

    def _read(self, node: Node, params: list) -> None:
        with self._keep(node.open("GET", "/events", params=params, timeout=None)) as resp:
            with self._cond:
                self._open += 1
                self._cond.notify_all()
            for line in resp:
                e = dict(_json.loads(line), node=node.name)
                dip = e.get("destination_address")
                if dip and dip in self._names:
                    e["destination_name"] = self._names[dip]
                with self._cond:
                    self.items.append(e)
                    self._cond.notify_all()

    def where(self, **match: Any) -> Table:
        with self._lock:
            return self.items.where(**match)

    def wait(self, n: int = 1, timeout: float = 10, **match: Any) -> Table:
        deadline = _time.monotonic() + timeout
        with self._cond:
            while True:
                got = self.items.where(**match)
                left = deadline - _time.monotonic()
                if len(got) >= n or left <= 0 or not self.running:
                    return got
                self._cond.wait(min(left, 0.5))

    def stop(self) -> Table:
        self._stop()
        return self.items

    def summary(self) -> dict[str, int]:
        c: _Counter[str] = _Counter()
        for e in list(self.items):
            name = e["event_name"]
            c[name if name != "skb.drop" else f"skb.drop:{e.get('drop_reason')}"] += 1
        return dict(c.most_common())

    def __repr__(self) -> str:
        state = "running" if self.running else "stopped"
        err = f" errors={self.errors}" if self.errors else ""
        return f"<Events {state}: {len(self.items)} {self.summary()}{err}>"


class Capture(_Stream):
    def __init__(self, node: Node, pod: str, path: str, params: list) -> None:
        super().__init__()
        self.pod, self.path, self.bytes, self.node = pod, path, 0, node.name
        self._start(self._read, node, params)

    def _read(self, node: Node, params: list) -> None:
        resp = node.open("GET", "/pcap", params=params, timeout=None)
        # Only whole blocks go to the file, so readers never see a cut one.
        buf, pcapng = b"", None
        with self._keep(resp), open(self.path, "wb") as f:
            while chunk := resp.read1(65536):
                buf += chunk
                if pcapng is None and len(buf) >= 4:
                    pcapng = buf[:4] == b"\x0a\x0d\x0d\x0a"
                n = _whole_blocks(buf, pcapng, start=self.bytes == 0)
                if n:
                    f.write(buf[:n])
                    f.flush()
                    self.bytes += n
                    buf = buf[n:]

    def wait(self, timeout: float = 70) -> Capture:
        for t in self._threads:
            t.join(timeout)
        return self

    def stop(self) -> Capture:
        self._stop()
        return self

    def tshark(self, *args: str) -> str:
        """Runs tshark on the file with args and returns its output, with the teletap plugin loaded
        and Community ID on, so that communityid.hash joins packets with teletap.community_id.

        Raises TeletapError when tshark is missing or fails."""
        tshark = _shutil.which("tshark")
        if tshark is None:
            raise TeletapError("tshark not found")
        cmd = [tshark, "-r", self.path, "--enable-protocol", "communityid"]
        if not _tshark_has_plugin(tshark):
            cmd += ["-X", "lua_script:" + _PLUGIN]
        out = _subprocess.run([*cmd, *args], capture_output=True, text=True)
        if out.returncode != 0:
            raise TeletapError(f"tshark: {out.stderr.strip()}")
        return out.stdout

    def __repr__(self) -> str:
        state = "running" if self.running else "done"
        err = f" errors={self.errors}" if self.errors else ""
        where = f"{self.pod} on {self.node} -> {self.path}"
        return f"<Capture {where}: {state}, {self.bytes} bytes{err}>"


_PLUGIN = _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "..", "wireshark",
                       "teletap.lua")  # fmt: skip
# The running or last capture to each file, by real path.
_captures: dict[str, Capture] = {}


@_functools.cache
def _tshark_has_plugin(tshark: str) -> bool:
    # Loading the plugin with -X when Wireshark has it installed fails with a duplicate.
    out = _subprocess.run([tshark, "-G", "plugins"], capture_output=True, text=True).stdout
    return "teletap.lua" in out


def _whole_blocks(buf: bytes, pcapng: bool | None, start: bool) -> int:
    """Return the length of the whole blocks (pcapng) or records (pcap) at the start of buf.

    buf starts at a block boundary, and at the start of the stream if start. teletap writes
    little-endian files."""
    if pcapng is None:
        return 0
    off = 24 if start and not pcapng else 0
    if len(buf) < off:
        return 0
    while True:
        if pcapng and off + 8 <= len(buf):
            n = _struct.unpack_from("<I", buf, off + 4)[0]
        elif not pcapng and off + 16 <= len(buf):
            n = 16 + _struct.unpack_from("<I", buf, off + 8)[0]
        else:
            return off
        if n < 12 or off + n > len(buf):
            return off
        off += n


__all__ = [
    "Teletap",
    "fault_spec",
    "Fault",
    "Recording",
    "compare",
    "Events",
    "Capture",
    "Table",
    "TeletapError",
]
