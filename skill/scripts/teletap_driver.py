"""teletap from a pysess session: network faults, inspection and tracing of pods.

api() prints the API, help(name) shows the details.

teletap runs on every node and acts only on its own node's pods. Teletap() reaches every
node's daemon through kubectl port-forward, sends each change to all of them and merges
what they report.

Stdlib only. The module is loaded into the session's globals, so variables the caller defines
would shadow plain module imports: every import is aliased.

Checks (run after editing):
    uvx ruff format --line-length 100 teletap_driver.py
    uvx ruff check --line-length 100 --select E,W,F,I,UP,B,SIM teletap_driver.py
"""

from __future__ import annotations

import concurrent.futures as _futures
import contextlib as _contextlib
import inspect as _inspect
import json as _json
import socket as _socket
import struct as _struct
import subprocess as _subprocess
import threading as _threading
import time as _time
import urllib.error as _urlerror
import urllib.parse as _urlparse
import urllib.request as _urlrequest
from collections import Counter as _Counter
from collections.abc import Callable, Iterator
from typing import Any

NETEM_KEYS = (
    "delay_ms", "jitter_ms", "loss_pct", "loss_burst", "duplicate_pct",
    "corrupt_pct", "reorder_pct", "rate_kbit", "limit",
)  # fmt: skip
MATCH_KEYS = ("tcp_flags", "after_bytes", "after_s", "connections_pct", "dns_names")
DIRECTIONS = ("egress", "ingress", "both")


class TeletapError(Exception):
    """An error reported by teletap or kubectl."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class _ConnectionLost(Exception):
    pass


Column = tuple[str, "str | Callable[[dict], Any]"]


class Table(list):
    """Rows (dicts) that print as an aligned table, and are still a list for code.

    t.where(type="drop", pod=lambda p: "client" in p) filters. t.columns sets what prints.
    """

    def __init__(self, rows: Any = (), columns: tuple[Column, ...] = ()):
        super().__init__(rows)
        self.columns = columns

    def __getitem__(self, i: Any) -> Any:
        v = super().__getitem__(i)
        return Table(v, self.columns) if isinstance(i, slice) else v

    def where(self, **match: Any) -> Table:
        """Rows whose fields equal the values, or satisfy them if callable."""
        return Table((r for r in self if _matches(r, match)), self.columns)

    def __repr__(self) -> str:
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
    ("TRACING", lambda r: "yes" if r["features"]["tracing"]
     else f"no: {r['features'].get('tracing_error', '')}"),
)  # fmt: skip
COUNTER_COLUMNS: tuple[Column, ...] = (
    ("POD", "pod"), ("CONNECTS", "connects"), ("RETRANS", "retransmits"),
    ("RST_OUT", "resets_sent"), ("RST_IN", "resets_received"),
    ("DROPS", lambda r: _drops(r["drops"])), ("NODE", "node"),
)  # fmt: skip


def _addr(a: dict | None) -> str:
    """{ip, port} as ip:port ([ip]:port for IPv6), "*" for none."""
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


def _drops(drops: dict[str, int]) -> str:
    return ",".join(f"{k}={v}" for k, v in sorted(drops.items(), key=lambda kv: -kv[1]))


def _svc_ports(ports: list[dict]) -> str:
    parts = []
    for p in ports:
        tp = p.get("target_port")
        spec = f"{p['port']}->{tp}" if tp and tp != p["port"] else str(p["port"])
        parts.append(f"{spec}/{p.get('protocol', 'tcp')}")
    return ",".join(parts) or "-"


KILL_COLUMNS: tuple[Column, ...] = (
    ("POD", "pod"), ("LOCAL", lambda r: _addr(r.get("local"))),
    ("REMOTE", lambda r: _addr(r.get("remote"))), ("STATE", "state"), ("ERROR", "error"),
    ("NODE", "node"),
)  # fmt: skip
EVENT_COLUMNS: tuple[Column, ...] = (
    ("TIME", lambda e: e["time"][11:26]), ("POD", "pod"), ("TYPE", "type"), ("PROTO", "proto"),
    ("SRC", lambda e: _addr(e["src"])), ("DST", lambda e: _addr(e["dst"])),
    ("PEER", "dst_name"),
    ("DETAIL", lambda e: _event_detail(e)), ("NODE", "node"),
)  # fmt: skip


def _event_detail(e: dict) -> str:
    if e["type"] == "connect":
        return f"{e.get('connect_ms', 0):.1f} ms"
    if e["type"] == "state":
        return f"{e.get('old_state', '')} -> {e.get('state', '')}"
    if e["type"] == "drop":
        return e.get("reason", "")
    return e.get("state", "")


class Fault(dict):
    """A fault as teletap reports it: the spec plus "status": {node: {...}}.

    Also a context manager that deletes the fault on exit: with tt.set(...): ...
    """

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
            for k in ("matched", "connections", "answered"):
                if st.get(k):
                    parts.append(f"{k} {st[k]}")
            for i in st.get("installs", []):
                drops = f" {i['drops']} drops" if i.get("drops") else ""
                parts.append(f"{i['direction']} {i['interface']}: {i['packets']} pkts{drops}")
            if st.get("error"):
                parts.append(f"ERROR {st['error']}")
            lines.append(f"  {node}: " + " | ".join(parts))
        if len(lines) == 1:
            lines.append("  (disabled)" if self.get("disabled") else "  (no matching pods)")
        return "\n".join(lines)

    def errors(self) -> list[str]:
        """Errors reported by nodes, as "node: error"."""
        return [
            f"{n}: {st['error']}" for n, st in self.get("status", {}).items() if st.get("error")
        ]

    def __enter__(self) -> Fault:
        return self

    def __exit__(self, *exc: Any) -> None:
        if self._tt:
            self._tt.delete(self["name"])


class Faults(list):
    """Faults in order. Prints one block per fault."""

    def __repr__(self) -> str:
        return "\n".join(map(repr, self)) or "(no faults)"


def fault_spec(name: str, pods: Any = None, peers: Any = None, *, ports: Any = None,
               direction: str | None = None, ttl_s: float | None = None,
               disabled: bool = False, reject: bool = False, dns_answer: str | None = None,
               close: str | None = None, redirect: str | None = None,
               **params: Any) -> dict:  # fmt: skip
    """Build the JSON spec of a fault from flat parameters.

    pods, peers: selectors or lists of them. Netem parameters (delay_ms, loss_pct, ...) make
    a netem action. reject=True, dns_answer="nxdomain", close="reset" or "fin", and
    redirect="ns/svc[:port]" (or "ip[:port]") are the other actions.
    Match conditions: tcp_flags, after_bytes, after_s, connections_pct, dns_names.
    """
    netem = {k: params.pop(k) for k in NETEM_KEYS if k in params}
    match = {k: params.pop(k) for k in MATCH_KEYS if k in params}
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
    spec = {"name": name, "pods": _as_list(pods), "peers": _as_list(peers),
            "ports": _as_list(ports), "direction": direction, "match": match or None,
            "action": action, "disabled": disabled, "ttl_s": ttl_s}  # fmt: skip
    return {k: v for k, v in spec.items() if v not in (None, False, [])}


def _spec(f: dict) -> dict:
    """A fault spec from a dict: nested as the API has it (with "action"), or flat."""
    f = {k: v for k, v in f.items() if k not in ("created", "expires", "status")}
    return f if "action" in f else fault_spec(**f)


class Node:
    """The teletap daemon of one node, at a local URL."""

    def __init__(self, name: str, url: str, proc: _subprocess.Popen | None = None):
        self.name, self.url, self.proc = name, url.rstrip("/"), proc

    def __repr__(self) -> str:
        return f"<Node {self.name} {self.url}>"

    def open(self, method: str, path: str, body: Any = None, params: Any = None,
             timeout: float | None = 30) -> Any:  # fmt: skip
        url = self.url + path
        if params:
            url += "?" + _urlparse.urlencode([(k, v) for k, v in params if v is not None])
        data = _json.dumps(body).encode() if body is not None else None
        req = _urlrequest.Request(url, data=data, method=method)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            return _urlrequest.urlopen(req, timeout=timeout)
        except _urlerror.HTTPError as e:
            msg = e.read().decode(errors="replace")
            with _contextlib.suppress(ValueError, KeyError):
                msg = _json.loads(msg)["error"]
            raise TeletapError(f"{self.name}: {method} {path}: {msg}", e.code) from None
        except (_urlerror.URLError, ConnectionError) as e:
            raise _ConnectionLost(f"{self.name}: {e}") from None

    def json(self, method: str, path: str, body: Any = None, params: Any = None) -> Any:
        with self.open(method, path, body, params) as resp:
            return _json.load(resp)

    def close(self) -> None:
        if self.proc:
            with _contextlib.suppress(OSError):
                self.proc.stdin.close()  # type: ignore[union-attr]
            self.proc.wait()
            self.proc = None


# kubectl port-forward behind a shell that stops it when our end of the pipe closes, also
# when the session process dies (pysess kill does not stop child processes).
_FORWARD = """"$@" >/dev/null 2>&1 &
k=$!
read _
kill $k 2>/dev/null
"""


class Teletap:
    """All nodes' teletap daemons of a cluster, used as one.

    teletap runs on every node and acts on its own node's pods only. Teletap("kind-teletap")
    port-forwards to every node's daemon and calls them all in parallel: changes (faults,
    kill) go to every node, so they apply wherever the selected pods run. Results are
    merged: rows carry their "node" and faults their status per node. nodes=[...] limits to
    some nodes, urls=[...] talks to daemons directly. namespace, selector (label selector of
    the DaemonSet's pods) and port (TELETAP_LISTEN's) fit a customized deployment.
    Reconnects when a port-forward breaks, e.g. after a redeploy. close() stops the
    port-forwards.
    """

    def __init__(self, context: str | None = None, nodes: list[str] | None = None,
                 urls: list[str] | None = None, namespace: str = "teletap",
                 selector: str = "app=teletap", port: int = 9050):  # fmt: skip
        self.context, self.only, self.urls, self.namespace = context, nodes, urls, namespace
        self.selector, self.port = selector, port
        self.nodes: list[Node] = []
        self._connect()

    def __repr__(self) -> str:
        return f"<Teletap {self.context or '(current context)'}: {[n.name for n in self.nodes]}>"

    def close(self) -> None:
        """Stop the port-forwards."""
        for n in self.nodes:
            n.close()
        self.nodes = []

    def __enter__(self) -> Teletap:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def _kubectl(self) -> list[str]:
        return ["kubectl", *(["--context", self.context] if self.context else []),
                "-n", self.namespace]  # fmt: skip

    def _connect(self) -> None:
        self.close()
        if self.urls:
            self.nodes = [Node(u, u) for u in self.urls]
            return
        out = _subprocess.run([*self._kubectl(), "get", "pods", "-l", self.selector, "-o", "json"],
                              capture_output=True, text=True)  # fmt: skip
        if out.returncode != 0:
            raise TeletapError(f"kubectl get pods: {out.stderr.strip()}")
        pods = sorted(
            (p["spec"].get("nodeName", "?"), p["metadata"]["name"])
            for p in _json.loads(out.stdout)["items"]
            if p["status"].get("phase") == "Running"
        )
        if self.only:
            pods = [p for p in pods if p[0] in self.only]
        if not pods:
            raise TeletapError(
                f"no running pods with labels {self.selector!r} in namespace {self.namespace!r}"
            )
        for node, pod in pods:
            with _socket.socket() as s:
                s.bind(("127.0.0.1", 0))
                port = s.getsockname()[1]
            cmd = [*self._kubectl(), "port-forward", f"pod/{pod}", f"{port}:{self.port}"]
            proc = _subprocess.Popen(["sh", "-c", _FORWARD, "sh", *cmd], stdin=_subprocess.PIPE)
            self.nodes.append(Node(node, f"http://127.0.0.1:{port}", proc))
        for n in self.nodes:
            _wait_port(n)

    def _each(self, method: str, path: str, body: Any = None, params: Any = None) -> list:
        """Send the request to all nodes in parallel. Returns [(node, result)] in node order."""

        def all_nodes() -> list:
            with _futures.ThreadPoolExecutor(len(self.nodes)) as ex:
                fs = [ex.submit(n.json, method, path, body, params) for n in self.nodes]
                return [(n, f.result()) for n, f in zip(self.nodes, fs, strict=True)]

        try:
            return all_nodes()
        except _ConnectionLost:
            self._connect()  # port-forward broke, e.g. teletap was redeployed: retry once
            return all_nodes()

    def _one(self, method: str, path: str, body: Any = None, params: Any = None) -> Any:
        """Send a cluster-wide request to one node, reconnecting once if the tunnel dropped."""
        try:
            return self.nodes[0].json(method, path, body, params)
        except _ConnectionLost:
            self._connect()
            return self.nodes[0].json(method, path, body, params)

    def _rows(self, method: str, path: str, body: Any = None, params: Any = None) -> list:
        """Rows of all nodes, each with its "node"."""
        return [dict(r, node=n.name) for n, rs in self._each(method, path, body, params)
                for r in rs]  # fmt: skip

    def _faults(self, per_node: Any) -> Faults:
        merged: dict[str, Fault] = {}
        for node, faults in per_node:
            for f in faults:
                status = f.pop("status")
                m = merged.setdefault(f["name"], Fault({**f, "status": {}}))
                m._tt = self
                m["status"][node.name] = status
        return Faults(merged.values())

    @staticmethod
    def _check(faults: Faults) -> Faults:
        errors = [f"{f['name']} on {e}" for f in faults for e in f.errors()]
        if errors:
            raise TeletapError(", ".join(errors))
        return faults

    # -- nodes, pods and faults

    def info(self) -> Table:
        """Each node's teletap: version, kernel, whether tracing works."""
        return Table((r for _, r in self._each("GET", "/")), INFO_COLUMNS)

    def pods(self, namespace: str | None = None) -> Table:
        """Pods of all nodes, optionally of one namespace."""
        rows = self._rows("GET", "/pods")
        rows = [p for p in rows if namespace is None or p["namespace"] == namespace]
        return Table(sorted(rows, key=lambda p: (p["namespace"], p["name"])), POD_COLUMNS)

    def services(self, namespace: str | None = None) -> Table:
        """Kubernetes Services with ClusterIPs, endpoints, and ports, optionally of one namespace."""
        params = _params(namespace=namespace) if namespace is not None else None
        rows = self._one("GET", "/services", params=params)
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
        """All faults, in order, with status per node: pods, peers, counters, errors."""
        return self._faults(self._each("GET", "/faults"))

    def get(self, name: str) -> Fault:
        """One fault by name."""
        for f in self.faults():
            if f["name"] == name:
                return f
        raise TeletapError(f"fault {name!r} not found")

    def set(self, name: str, pods: Any, peers: Any = None, *, check: bool = True,
            **params: Any) -> Fault:  # fmt: skip
        """Create or update a fault on all nodes: tt.set("slow", "demo/app=client", "demo/echo",
        delay_ms=100). See fault_spec and SKILL.md for the parameters.

        Raises if a node reports an error resolving it, unless check is False.
        The result is also a context manager that deletes the fault on exit.
        """
        spec = fault_spec(name, pods, peers, **params)
        path = "/faults/" + _urlparse.quote(name, safe="")
        faults = self._faults((n, [f]) for n, f in self._each("PUT", path, spec))
        return (self._check(faults) if check else faults)[0]

    def apply(self, faults: list[dict], check: bool = True) -> Faults:
        """Replace all faults with this ordered list of specs: dicts, flat as set() takes
        them (name, pods, peers, delay_ms=...) or nested as the API returns them."""
        specs = [_spec(f) for f in faults]
        merged = self._faults(self._each("PUT", "/faults", specs))
        return self._check(merged) if check else merged

    def delete(self, name: str) -> Fault:
        """Remove a fault and return it as it was."""
        path = "/faults/" + _urlparse.quote(name, safe="")
        removed = []
        for n in self.nodes:
            try:
                removed.append((n, [n.json("DELETE", path)]))
            except TeletapError as e:
                if e.status != 404:
                    raise
        if not removed:
            raise TeletapError(f"fault {name!r} not found")
        return self._faults(removed)[0]

    def clear(self) -> Faults:
        """Remove all faults and return them as they were."""
        return self._faults(self._each("DELETE", "/faults"))

    @_contextlib.contextmanager
    def scenario(self, *faults: dict) -> Iterator[Faults]:
        """Apply exactly these faults inside the block. The previous faults come back after."""
        previous = [_spec(f) for f in self.faults()]
        try:
            yield self.apply(list(faults))
        finally:
            self.apply(previous, check=False)

    def kill(self, pods: Any, peers: Any = None, ports: Any = None, fin: bool = False) -> Table:
        """End the TCP connections of pods to peers, on ports, once.

        By default both ends see a reset. fin=True closes them cleanly instead: the peer sees
        a FIN after the data already sent, the local application its next write failing.
        """
        body = {"pods": _as_list(pods), "peers": _as_list(peers), "ports": _as_list(ports)}
        if fin:
            body["fin"] = True
        rows = self._rows("POST", "/kill", body)
        return Table(rows, KILL_COLUMNS)

    # -- inspection

    def sockets(self, pods: Any = None, peers: Any = None, ports: Any = None,
                proto: str | None = None, states: Any = None, resolve: bool = True) -> Table:  # fmt: skip
        """Sockets of pods, lsof style: process, addresses, state, TCP rtt/retransmits.

        All filters are optional and take a value or a list. states: ESTABLISHED, LISTEN, ...
        Full TCP info per row in row["tcp"]. resolve=True annotates remote IPs with Pod/Service names.
        """
        params = _params(pods=pods, peers=peers, ports=ports, proto=proto, states=states)
        rows = self._rows("GET", "/sockets", params=params)
        if resolve and rows:
            names = self.ip_names()
            for r in rows:
                rip = (r.get("remote") or {}).get("ip")
                if rip and rip in names:
                    r["remote_name"] = names[rip]
        return Table(sorted(rows, key=lambda r: (r["pod"], r["pid"], r["fd"])), SOCKET_COLUMNS)

    def conntrack(self, pods: Any = None, peers: Any = None, ports: Any = None,
                  flush: bool = False, resolve: bool = True) -> Table:  # fmt: skip
        """Conntrack entries (Service NAT) of the nodes. flush=True deletes them.

        Without pods, all entries of the nodes. Deleting makes the next packets go through
        Service load balancing again. resolve=True annotates dst/dnat IPs with Pod/Service names.
        """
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
        return Table(rows, CONNTRACK_COLUMNS)

    def counters(self, pods: Any = None) -> Table:
        """Per-pod totals since teletap started: connects, retransmits, resets, drops by reason."""
        rows = self._rows("GET", "/counters", params=_params(pods=pods))
        return Table(sorted(rows, key=lambda r: r["pod"]), COUNTER_COLUMNS)

    # -- background

    def events(self, pods: Any = None, peers: Any = None, ports: Any = None,
               types: Any = None, duration: float = 0, resolve: bool = True) -> Events:  # fmt: skip
        """Collect TCP events and packet drops in the background, as Events.

        types: connect, state, retransmit, reset_sent, reset_received, drop (value or list).
        Runs until ev.stop() or duration seconds (0 = no limit).
        """
        params = _params(pods=pods, peers=peers, ports=ports, types=types, duration=duration)
        names = self.ip_names() if resolve else {}
        return Events(self.nodes, params, names)

    def pcap(self, pod: str, path: str, peers: Any = None, ports: Any = None,
             proto: str | None = None, duration: float = 60, count: int | None = None,
             format: str = "pcapng", snaplen: int | None = None,
             tls_keys: bool = False) -> Capture:  # fmt: skip
        """Capture one pod's eth0 into a pcapng (or format="pcap") file in the background.

        peers, ports, proto filter (either end). snaplen keeps that many bytes per packet
        (128: headers only). Stops after duration seconds (0 = no limit), count packets,
        or cap.stop(). pcapng records the direction of each packet, kernel timestamps (ns)
        and the pod, node and request as comments. tls_keys=True (pcapng only) embeds the
        TLS keys of the handshakes in the capture, from the app's SSLKEYLOGFILE, so
        Wireshark decrypts them: the file then holds secrets.
        """
        params = _params(pod=pod, peers=peers, ports=ports, proto=proto, duration=duration,
                         count=count, format=format, snaplen=snaplen,
                         tls_keys="true" if tls_keys else None)  # fmt: skip
        return Capture(self.nodes, pod, path, params)


def _wait_port(node: Node, timeout: float = 15) -> None:
    port = int(node.url.rsplit(":", 1)[1])
    deadline = _time.monotonic() + timeout
    while _time.monotonic() < deadline:
        with _contextlib.suppress(OSError), _socket.create_connection(("127.0.0.1", port), 0.5):
            return
        _time.sleep(0.1)
    node.close()
    raise TeletapError(f"port-forward to teletap on {node.name} did not come up")


def _params(**kw: Any) -> list[tuple[str, Any]]:
    return [(k, v) for k, vs in kw.items() for v in _as_list(vs)]


def _as_list(v: Any) -> list:
    if v is None:
        return []
    return list(v) if isinstance(v, (list, tuple)) else [v]


class _Stream:
    """Reads one HTTP stream per node in daemon threads until stopped."""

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
        except Exception as e:  # noqa: BLE001 - kept for the caller
            if not self._stopped:
                self.errors.append(str(e))

    def _keep(self, resp: Any) -> Any:
        with self._lock:
            if self._stopped:
                resp.close()
            self._resps.append(resp)
        return resp

    @property
    def running(self) -> bool:
        """Whether a stream is still open."""
        return any(t.is_alive() for t in self._threads)

    def _stop(self) -> None:
        with self._lock:
            self._stopped = True
            resps = list(self._resps)
        for r in resps:
            with _contextlib.suppress(Exception):
                r.fp.raw._sock.shutdown(_socket.SHUT_RDWR)  # wake a blocked read
            with _contextlib.suppress(Exception):
                r.close()
        for t in self._threads:
            t.join(2)


class Events(_Stream):
    """TCP events and packet drops collected in the background from all nodes.

    ev.items is a Table of all events so far. ev.where(type="drop") filters it.
    ev.wait(type="connect") blocks until such an event arrives. ev.stop() ends collection.
    """

    def __init__(self, nodes: list[Node], params: list, names: dict[str, str] | None = None) -> None:
        super().__init__()
        self.items = Table(columns=EVENT_COLUMNS)
        self._names = names or {}
        self._cond = _threading.Condition(self._lock)
        for n in nodes:
            self._start(self._read, n, params)

    def _read(self, node: Node, params: list) -> None:
        with self._keep(node.open("GET", "/events", params=params, timeout=None)) as resp:
            for line in resp:
                e = dict(_json.loads(line), node=node.name)
                dip = (e.get("dst") or {}).get("ip")
                if dip and dip in self._names:
                    e["dst_name"] = self._names[dip]
                with self._cond:
                    self.items.append(e)
                    self._cond.notify_all()

    def where(self, **match: Any) -> Table:
        """Events so far whose fields match (values or callables), as a Table."""
        with self._lock:
            return self.items.where(**match)

    def wait(self, n: int = 1, timeout: float = 10, **match: Any) -> Table:
        """Wait until n events matching the fields have arrived, and return them."""
        deadline = _time.monotonic() + timeout
        with self._cond:
            while True:
                got = self.items.where(**match)
                left = deadline - _time.monotonic()
                if len(got) >= n or left <= 0 or not self.running:
                    return got
                self._cond.wait(min(left, 0.5))

    def stop(self) -> Table:
        """Stop collecting and return all events."""
        self._stop()
        return self.items

    def summary(self) -> dict[str, int]:
        """Event counts by type, drops also by reason."""
        c: _Counter[str] = _Counter()
        for e in list(self.items):
            c[e["type"] if e["type"] != "drop" else f"drop:{e.get('reason')}"] += 1
        return dict(c.most_common())

    def __repr__(self) -> str:
        state = "running" if self.running else "stopped"
        err = f" errors={self.errors}" if self.errors else ""
        return f"<Events {state}: {len(self.items)} {self.summary()}{err}>"


class Capture(_Stream):
    """A pcapng (or pcap) of one pod's eth0 written to a file in the background.

    cap.wait() until it ends, cap.stop() to end it now, cap.packets() to list what was caught.
    """

    def __init__(self, nodes: list[Node], pod: str, path: str, params: list) -> None:
        super().__init__()
        self.pod, self.path, self.bytes, self.node = pod, path, 0, None
        self._start(self._read, nodes, params)

    def _read(self, nodes: list[Node], params: list) -> None:
        for node in nodes:
            try:
                resp = node.open("GET", "/pcap", params=params, timeout=None)
            except TeletapError as e:
                if e.status == 404:
                    continue  # the pod is on another node
                raise
            self.node = node.name
            with self._keep(resp), open(self.path, "wb") as f:
                while chunk := resp.read1(65536):
                    f.write(chunk)
                    f.flush()
                    self.bytes += len(chunk)
            return
        raise TeletapError(f"no pod matching {self.pod!r} on any node")

    def wait(self, timeout: float = 70) -> Capture:
        """Wait until the capture ends (duration or count reached)."""
        for t in self._threads:
            t.join(timeout)
        return self

    def stop(self) -> Capture:
        """End the capture now."""
        self._stop()
        return self

    def packets(self) -> Table:
        """Packets captured so far: time, direction, addresses, protocol, TCP flags, length."""
        return read_pcap(self.path)

    def stats(self) -> dict | None:
        """Statistics from the last pcapng statistics block so far (every 5 s and at the end).

        received: packets the socket got; kernel_drops: lost in the socket buffer; matched:
        passed the filter; written: sent to us; user_drops: matched - written (teletap's queue
        was full; exact in the final block). comments: in the final block only, why the capture
        stopped and what changed meanwhile (fault, kernel drop and pod TCP counters). None for
        legacy pcap or before the first block.
        """
        return _last_isb(self.path)

    def __repr__(self) -> str:
        state = "running" if self.running else "done"
        err = f" errors={self.errors}" if self.errors else ""
        st = self.stats()
        if st and (st["kernel_drops"] or st["user_drops"]):
            err += f", drops kernel={st['kernel_drops']} user={st['user_drops']}"
        where = f"{self.pod} on {self.node or '?'} -> {self.path}"
        return f"<Capture {where}: {state}, {self.bytes} bytes{err}>"


PACKET_COLUMNS: tuple[Column, ...] = (
    ("TIME", "time"), ("DIR", "dir"), ("SRC", "src"), ("DST", "dst"), ("SRC_NAME", "src_name"),
    ("DST_NAME", "dst_name"), ("PROTO", "proto"), ("FLAGS", "flags"), ("LEN", "len"),
    ("INFO", "info"),
)  # fmt: skip

_SHB_TYPE = b"\x0a\x0d\x0d\x0a"  # pcapng magic: Section Header Block type
_TCP_FLAGS = ((0x02, "S"), (0x10, "."), (0x08, "P"), (0x01, "F"), (0x04, "R"))


def read_pcap(path: str) -> Table:
    """Read a pcapng or pcap file (Ethernet, as teletap writes it) into a Table of packets.

    A partial last packet (capture still running or cut off) is left out. src_name and
    dst_name are the pod or Service (namespace/name) from pcapng name resolution blocks.
    TCP events and injected-fault changes (pcapng journal entries) are rows with proto "event", the
    message in info, and src/dst of the connection, if any. Packet comments (e.g. the Service
    DNAT and the owning process on the first packet of a flow) are in info, joined by "; ".
    """
    with open(path, "rb") as f:
        data = f.read()
    names: dict[str, str] = {}  # IP -> namespace/name, filled as name blocks are read
    packets = _pcapng_packets(data, names) if data[:4] == _SHB_TYPE else _pcap_packets(data)
    rows = []
    for ns, direction, pkt, length, comments in packets:
        sec, frac = divmod(ns, 1_000_000_000)
        row = {"time": _time.strftime("%H:%M:%S", _time.gmtime(sec)) + f".{frac:09d}",
               "dir": direction, "src": "", "dst": "", "src_name": None, "dst_name": None,
               "proto": "", "flags": "", "len": length, "info": "; ".join(comments)}  # fmt: skip
        if isinstance(pkt, dict):  # journal entry
            row.update(proto="event", info=pkt.get("MESSAGE", ""), len=None)
            for k in ("src", "dst"):
                row[k] = pkt.get(f"TELETAP_{k.upper()}", "")
                row[f"{k}_name"] = names.get(_host(row[k]))
        else:
            _decode(pkt, row, names)
        rows.append(row)
    return Table(rows, PACKET_COLUMNS)


def _host(addr: str) -> str:
    """The IP of ip:port, [ip]:port or a bare IP, as in journal entries."""
    if addr.startswith("["):
        return addr[1:].partition("]")[0]
    return addr.rpartition(":")[0] if addr.count(":") == 1 else addr


def _pcap_packets(data: bytes) -> Iterator[tuple[int, str, bytes, int, list[str]]]:
    """Legacy pcap records as (time ns, "", data, original length, no comments)."""
    off = 24
    while off + 16 <= len(data):
        sec, usec, caplen, length = _struct.unpack_from("<IIII", data, off)
        pkt = data[off + 16 : off + 16 + caplen]
        if len(pkt) < caplen:
            return  # partial last record
        off += 16 + caplen
        yield sec * 1_000_000_000 + usec * 1000, "", pkt, length, []


def _pcapng_packets(
    data: bytes, names: dict[str, str]
) -> Iterator[tuple[int, str, bytes | dict[str, str], int, list[str]]]:
    """pcapng Enhanced Packet Blocks as (time ns, "in"/"out"/"", data, original length, comments).

    Name Resolution Blocks, which come before the packets they name, go into names. systemd
    Journal Export Blocks are (time ns, "", fields, 0, []).
    """
    bo, off, tsresol = "<", 0, []  # byte order from the SHB; units per second per interface
    while off + 12 <= len(data):
        if data[off : off + 4] == _SHB_TYPE:  # same in either byte order
            bo = "<" if data[off + 8 : off + 12] == b"\x4d\x3c\x2b\x1a" else ">"
            tsresol = []
        btype, blen = _struct.unpack_from(bo + "II", data, off)
        if blen < 12 or off + blen > len(data):
            return  # partial last block
        body = data[off + 8 : off + blen - 4]
        off += blen
        if btype == 1:  # IDB
            opts = _pcapng_options(body[8:], bo)
            tsresol.append(_tsresol(opts.get(9, [b"\x06"])[0]))
        elif btype == 4:  # NRB
            _nrb_names(body, bo, names)
        elif btype == 6 and len(body) >= 20:  # EPB
            ifc, hi, lo, caplen, length = _struct.unpack_from(bo + "IIIII", body)
            pkt = body[20 : 20 + caplen]
            opts = _pcapng_options(body[20 + (caplen + 3) // 4 * 4 :], bo)
            direction = ""
            if 2 in opts and len(opts[2][0]) >= 4:
                flags = _struct.unpack_from(bo + "I", opts[2][0])[0]
                direction = {1: "in", 2: "out"}.get(flags & 3, "")
            units = tsresol[ifc] if ifc < len(tsresol) else 1_000_000
            comments = [c.decode(errors="replace") for c in opts.get(1, [])]
            yield ((hi << 32 | lo) * 1_000_000_000 // units, direction, pkt, length, comments)
        elif btype == 9:  # systemd Journal Export Block
            fields = _journal_fields(body)
            usec = int(fields.get("__REALTIME_TIMESTAMP", "0") or 0)
            yield usec * 1000, "", fields, 0, []


def _journal_fields(body: bytes) -> dict[str, str]:
    """Fields of a journal export format entry: NAME=value lines, or NAME, length, value."""
    fields, off = {}, 0
    body = body.rstrip(b"\0")  # padding
    while off < len(body):
        end = body.find(b"\n", off)
        if end < 0:
            end = len(body)
        line = body[off:end]
        if b"=" in line:
            name, _, value = line.partition(b"=")
            off = end + 1
        else:  # binary: NAME\n, little-endian 64-bit length, value, \n
            name, n = line, _struct.unpack_from("<Q", body, end + 1)[0]
            value, off = body[end + 9 : end + 9 + n], end + 10 + n
        fields[name.decode(errors="replace")] = value.decode(errors="replace")
    return fields


def _nrb_names(body: bytes, bo: str, names: dict[str, str]) -> None:
    """IPv4 and IPv6 records of a Name Resolution Block into names, as namespace/name.

    teletap names pods <pod>.<namespace>.pod and Services <svc>.<namespace>.svc.
    """
    for typ, values in _pcapng_options(body, bo).items():  # records are laid out like options
        if typ not in (1, 2):
            continue
        family, n = (_socket.AF_INET, 4) if typ == 1 else (_socket.AF_INET6, 16)
        for v in values:
            if len(v) <= n:
                continue
            name = v[n:].split(b"\0")[0].decode(errors="replace")
            parts = name.rsplit(".", 2)
            if len(parts) == 3 and parts[2] in ("pod", "svc"):
                name = f"{parts[1]}/{parts[0]}"
            names[_socket.inet_ntop(family, v[:n])] = name


_ISB_COUNTERS = {4: "received", 7: "kernel_drops", 6: "matched", 8: "written"}


def _last_isb(path: str) -> dict | None:
    """Counters and comments of the last Interface Statistics Block in a pcapng file.

    Walks block headers only, seeking over packets, so large files stay cheap.
    """
    try:
        f = open(path, "rb")  # noqa: SIM115 (closed below)
    except FileNotFoundError:
        return None
    with f:
        bo, body = "<", None
        while len(head := f.read(12)) == 12:
            if head[:4] == _SHB_TYPE:
                bo = "<" if head[8:12] == b"\x4d\x3c\x2b\x1a" else ">"
            elif f.tell() == 12:
                return None  # legacy pcap
            btype, blen = _struct.unpack_from(bo + "II", head)
            if blen < 12 or blen % 4:
                break
            if btype != 5:
                f.seek(blen - 12, 1)
                continue
            rest = f.read(blen - 12)
            if len(rest) < blen - 12:
                break  # partial last block
            body = (head + rest)[8 : blen - 4]
    if body is None:
        return None
    opts = _pcapng_options(body[12:], bo)
    st = {name: _struct.unpack(bo + "Q", opts[code][0])[0] if code in opts else 0
          for code, name in _ISB_COUNTERS.items()}  # fmt: skip
    st["user_drops"] = max(st["matched"] - st["written"], 0)
    st["comments"] = [c.decode(errors="replace") for c in opts.get(1, [])]
    return st


def _pcapng_options(b: bytes, bo: str) -> dict[int, list[bytes]]:
    opts: dict[int, list[bytes]] = {}
    off = 0
    while off + 4 <= len(b):
        code, n = _struct.unpack_from(bo + "HH", b, off)
        if code == 0:
            break
        opts.setdefault(code, []).append(b[off + 4 : off + 4 + n])
        off += 4 + (n + 3) // 4 * 4
    return opts


def _tsresol(v: bytes) -> int:
    """Units per second from if_tsresol: 10^n, or 2^n with the top bit set."""
    n = v[0] if v else 6
    return 2 ** (n & 0x7F) if n & 0x80 else 10**n


def _decode(pkt: bytes, row: dict, names: dict[str, str]) -> None:
    if len(pkt) < 14:
        return
    etype, off = _struct.unpack_from("!H", pkt, 12)[0], 14
    while etype in (0x8100, 0x88A8) and len(pkt) >= off + 4:  # VLAN tags
        etype, off = _struct.unpack_from("!H", pkt, off + 2)[0], off + 4
    ip = pkt[off:]
    if etype == 0x0800 and len(ip) >= 20:
        proto, hl = ip[9], (ip[0] & 0x0F) * 4
        src, dst, l4 = _socket.inet_ntop(_socket.AF_INET, ip[12:16]), _socket.inet_ntop(
            _socket.AF_INET, ip[16:20]), ip[hl:]  # fmt: skip
    elif etype == 0x86DD and len(ip) >= 40:
        proto, l4 = ip[6], ip[40:]
        src, dst = _socket.inet_ntop(_socket.AF_INET6, ip[8:24]), _socket.inet_ntop(
            _socket.AF_INET6, ip[24:40])  # fmt: skip
    else:
        row["proto"] = f"0x{etype:04x}"
        return
    row["src_name"], row["dst_name"] = names.get(src), names.get(dst)
    if etype == 0x86DD:
        src, dst = f"[{src}]", f"[{dst}]"
    names = {6: "tcp", 17: "udp", 1: "icmp", 58: "icmp6"}
    row["proto"] = names.get(proto, str(proto))
    if proto in (6, 17) and len(l4) >= 4:
        sp, dp = _struct.unpack_from("!HH", l4)
        src, dst = f"{src}:{sp}", f"{dst}:{dp}"
        if proto == 6 and len(l4) >= 14:
            row["flags"] = "".join(c for bit, c in _TCP_FLAGS if l4[13] & bit)
    row["src"], row["dst"] = src, dst


_API = (Teletap, fault_spec, Fault, Events, Capture, Table, read_pcap, TeletapError)


def _summary(obj: Any) -> str:
    return ((_inspect.getdoc(obj) or "").splitlines() or [""])[0]


def _signature(obj: Any) -> str:
    try:
        sig = _inspect.signature(obj)
    except (TypeError, ValueError):
        return "(...)"
    params = [
        p.replace(annotation=_inspect.Parameter.empty)
        for p in sig.parameters.values()
        if p.name not in ("self", "cls")
    ]
    return str(sig.replace(parameters=params, return_annotation=_inspect.Signature.empty))


def api(name: Any = None) -> None:
    """Print the driver API: signatures and one-line summaries. help(name) shows details."""
    for obj in [name] if name is not None else _API:
        print(f"{obj.__name__}{_signature(obj)}  # {_summary(obj)}")
        if not isinstance(obj, type):
            continue
        for attr, member in vars(obj).items():
            if attr.startswith("_"):
                continue
            if isinstance(member, property):
                print(f"  .{attr}  # {_summary(member)}")
            elif callable(member):
                print(f"  .{attr}{_signature(member)}  # {_summary(member)}")
