#!/usr/bin/env python3
"""Nodes: one Teletap acts on the pods of all nodes, also while a node cannot be reached.

client has a pod on each worker node, and echo runs on one of them. An address where no daemon
listens stands in for a node that is down.
"""

import os
import sys
import tempfile
import time

from common import CONTEXT, check, done, step, wait_ready
from teletap_driver import Teletap, TeletapError

DOWN = "http://127.0.0.1:1"
CLIENT = "demo/app=client"


def error(call) -> str:
    """Returns the text of the TeletapError that call raises, or "" if it succeeds."""
    try:
        call()
    except TeletapError as e:
        print(e)
        return str(e)
    return ""


def main() -> int:
    wait_ready()
    with Teletap(CONTEXT) as tt, tempfile.TemporaryDirectory() as tmp:
        step("one call reaches the pods on both workers")
        clients = tt.pods(CLIENT)
        print(clients)
        nodes = {p["node"] for p in clients}
        check("client runs on two nodes", len(clients) == 2 and len(nodes) == 2, nodes)
        socks = tt.sockets(CLIENT, "demo/echo", states="ESTABLISHED")
        check("sockets has rows of both", {s["node"] for s in socks} == nodes)
        with tt.set("demo-nodes", CLIENT, "demo/echo", delay_ms=20):
            time.sleep(2)
            fault = tt.get("demo-nodes")
            print(fault)
            busy = {i["node"] for i in fault.installs() if i["packets"]}
            check("the fault delays packets on both", busy == nodes, busy)

        step("pcap: one pod, on whichever node")
        path = os.path.join(tmp, "client.pcapng")
        refused = error(lambda: tt.pcap(CLIENT, path))
        check("a selector matching pods on two nodes is refused", "matches 2 pods" in refused)
        for p in clients:
            cap = tt.pcap(f"demo/{p['name']}", path, duration_s=2).wait()
            check(f"{p['name']} is captured", cap.node == p["node"] and cap.bytes > 0, cap)

        step("lose the port-forward of one node: only that node reconnects")
        lost, kept = (next(n for n in tt.nodes if n.name == name) for name in sorted(nodes))
        with tt.events(CLIENT, event_names="tcp.connect") as events:
            url = kept.url
            lost.close()
            again = tt.pods(CLIENT)
            check("both nodes answer", {p["node"] for p in again} == nodes and not again.errors)
            check("the other port-forward is the same", kept.url == url)
            seen = len(events.where(node=kept.name))
            tt.kill(CLIENT, "demo/echo")
            events.wait(seen + 1, node=kept.name)
            check("its event stream goes on", len(events.where(node=kept.name)) > seen)

        step("a node is down: the others still answer, and changes reach them")
        with Teletap(urls=[DOWN, *(n.url for n in tt.nodes)]) as partial:
            rows = partial.pods(CLIENT)
            print(rows)
            check("pods has the rows of the other nodes", len(rows) == 2)
            check("and names the node that failed", DOWN in "".join(rows.errors), rows.errors)
            failed = error(lambda: partial.set("demo-down", CLIENT, "demo/echo", delay_ms=1))
            check("set raises", DOWN in failed)
            check(
                "the fault is on the other nodes", "demo-down" in {f["name"] for f in tt.faults()}
            )
            failed = error(lambda: partial.delete("demo-down"))
            check("delete raises", DOWN in failed)
            left = {f["name"] for f in tt.faults()}
            check("the fault is gone from the other nodes", "demo-down" not in left, left)
    return done()


if __name__ == "__main__":
    sys.exit(main())
