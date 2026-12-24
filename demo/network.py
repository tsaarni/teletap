#!/usr/bin/env python3
"""Network: inspect the connections of client, then break them in each way teletap can.

client sends HTTP to the Service demo/echo over keep-alive connections. Each fault below is tried
with curl from the client pod, and its counters in the fault status show that it acted. TCP events
of client are streamed for the whole demo.
"""

import sys
import time

from common import CONTEXT, check, done, run_in, step, wait_ready
from teletap_driver import Teletap, TeletapError


def curl(url: str, *args: str):
    return run_in("client", "client", "curl", "-sS", "-m", "3", *args, url)


def main() -> int:
    wait_ready()
    with Teletap(CONTEXT) as tt:
        events = tt.events("demo/app=client")

        step("selectors: the same strings in every call, pods and Services too")
        ns = tt.pods("demo")
        print(ns)
        check("a namespace selects all its pods", len(ns) >= 4)
        apps = {p["labels"]["app"] for p in tt.pods("demo/app in (client,tls-client)")}
        check("label selector in kubectl syntax", apps == {"client", "tls-client"}, apps)
        dns = tt.pods("*/k8s-app=kube-dns")
        check(
            "*/labels selects in all namespaces", {p["namespace"] for p in dns} == {"kube-system"}
        )
        svcs = tt.services("demo/echo")
        check("services takes selectors", [s["name"] for s in svcs] == ["echo"], svcs)
        for bad, want in (("nosuch", "no such namespace"), ("app=client", "not a namespace")):
            try:
                tt.pods(bad)
                check(f"{bad!r} is an error", False)
            except TeletapError as e:
                check(f"{bad!r} is an error", want in str(e), e)

        step("sockets of client to echo, with the owning process")
        socks = tt.sockets("demo/app=client", "demo/echo", states="ESTABLISHED")
        print(socks)
        check("client has connections to echo", len(socks) > 0)
        owned = any(s.get("command") == "demo-client" for s in socks)
        check("sockets show the owning process", owned)

        step("conntrack: kube-proxy's NAT from the Service to echoserver")
        ct = tt.conntrack("demo/app=client", "demo/echo")
        print(ct)
        check("conntrack shows the Service DNAT", any(e.get("dnat") for e in ct))
        flushed = tt.conntrack("demo/app=client", "demo/echo", flush=True)
        check("conntrack entries deleted", len(flushed) > 0 and not flushed.errors, flushed.errors)

        step("kill: reset client's connections to echo once")
        killed = tt.kill("demo/app=client", "demo/echo")
        print(killed)
        check("connections reset", len(killed) > 0 and not any(k.get("error") for k in killed))

        step("reject: refuse connections to echo")
        with tt.set("demo-reject", "demo/app=client", "demo/echo", reject=True):
            out = curl("http://echo/")
            check("curl is refused", out.returncode != 0, out.stderr.strip())

        step("dns_answer: answer NXDOMAIN for echo's name")
        with tt.set("demo-nxdomain", "demo/app=client", "kube-system/kube-dns",
                    dns_names="echo.demo.svc.cluster.local", dns_answer="nxdomain"):  # fmt: skip
            out = curl("http://echo.demo.svc.cluster.local/")
            check("curl cannot resolve echo", "resolve" in out.stderr, out.stderr.strip())
            check("fault answered queries", tt.get("demo-nxdomain").counters()["answered"] > 0)

        step("drop SYNs to echo: connects hang")
        with tt.set("demo-nosyn", "demo/app=client", "demo/echo", tcp_flags="syn", loss_pct=100):
            out = curl("http://echo/", "--connect-timeout", "2")
            check("curl times out connecting", out.returncode == 28, out.stderr.strip())
            check("fault matched SYNs", tt.get("demo-nosyn").counters()["matched"] > 0)

        step("redirect: send connects to echo:80 to echo's HTTPS port instead")
        to_https = dict(ports=80, redirect="demo/echo:443")
        with tt.set("demo-redirect", "demo/app=client", "demo/echo", **to_https):
            out = curl("http://echo/")
            check("plain HTTP reaches the HTTPS port", "HTTPS" in out.stdout, out.stdout.strip())
            redirected = tt.get("demo-redirect").counters()["connections"]
            check("fault redirected connections", redirected > 0, redirected)

        step("close fin: close client's connections to echo cleanly, again and again")
        with tt.set("demo-fin", "demo/app=client", "demo/echo", close="fin") as f:
            time.sleep(3)
        # The fault keeps its final counters after the with block deletes it.
        closed = f.counters()["connections"]
        check("fault closed connections", closed > 0, closed)

        step("TCP events of client during the demo")
        events.stop()
        seen = events.summary()
        print(seen)
        check("events have connects", seen.get("tcp.connect", 0) > 0)
        resets = seen.get("tcp.reset_received", 0) + seen.get("tcp.reset_sent", 0)
        check("events have resets", resets > 0)
    return done()


if __name__ == "__main__":
    sys.exit(main())
