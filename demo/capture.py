#!/usr/bin/env python3
"""Capture: a 20 s pcapng of tls-client with every kind of event in it.

The capture has the TLS keys of tls-client's handshakes, taken from Go's crypto/tls without
SSLKEYLOGFILE, so Wireshark decrypts it. During it:
- its DNS queries are delayed by a fault for the whole capture,
- the hog sidecar fills its memory with awk: it crosses a recording's threshold, is OOM-killed and
  restarts, and the process events show awk's start and its end by SIGKILL,
- half of its connections are reset after 1750 bytes, from 5 s to 10 s.
The events in the file are printed with tshark and the teletap Wireshark plugin.
A second, 5 s capture of java-client has the TLS keys that a Java agent writes to SSLKEYLOGFILE.
"""

import argparse
import collections
import os
import re
import shutil
import sys
import time

from common import CONTEXT, check, done, start_in, step, wait_ready
from teletap_driver import Capture, Teletap

# Grows a string by 1 MiB every 0.1 s until the OOM killer stops it.
RAMP = 'BEGIN { while (1) { s = s sprintf("%1048576s", ""); system("sleep 0.1") } }'

# awk briefly holds two copies of its string, so the OOM kill comes at about 50% of the
# limit as sampled.
MEM_THRESHOLD = dict(name="mem", metric="memory.limit_utilization_pct", above=30)
EXPECTED = ("fault.active", "fault.installed", "fault.removed", "threshold.crossed",
            "container.oom_kill", "container.exit", "container.start", "process.exec",
            "process.exit", "capture.stop")  # fmt: skip


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("output", nargs="?", default="sample.pcapng", help="pcapng file to write")
    path = os.path.abspath(p.parse_args().output)
    wait_ready()

    with Teletap(CONTEXT) as tt:
        # hog may have just restarted after an OOM kill.
        tt.wait_running("demo/app=tls-client", "hog")

        step("delay DNS of tls-client, record hog with a memory threshold, capture 20 s")
        # Separate peers: each packet gets only the first matching fault.
        with (
            tt.set("demo-slow-dns", "demo/app=tls-client", "kube-system/kube-dns", delay_ms=5),
            tt.record("demo-hog", "demo/app=tls-client", "hog", interval_s=0.5, ttl_s=60,
                      thresholds=[MEM_THRESHOLD]),
        ):  # fmt: skip
            cap = tt.pcap("demo/app=tls-client", path, duration_s=20, tls_keys=True)

            step("fill hog's memory until it is OOM-killed")
            start_in("tls-client", "hog", "awk", RAMP)
            time.sleep(5)

            step("reset half of tls-client's connections after 1750 bytes, for 5 s")
            with tt.set("demo-reset", "demo/app=tls-client", "demo/echo",
                        connections_pct=50, after_bytes=1750, close="reset") as f:  # fmt: skip
                print(f)
                time.sleep(5)
            cap.wait(timeout=30)

        print(cap)
        ok = not cap.errors and cap.bytes > 0
        check("capture written without errors", ok, cap.errors or path)

        step("capture java-client 5 s, with the TLS keys of its Java agent")
        java_path = os.path.splitext(path)[0] + "-java.pcapng"
        # A capture left running, as after an exception: the next capture to its file stops it.
        left = tt.pcap("demo/app=java-client", java_path, duration_s=0)
        with tt.pcap("demo/app=java-client", java_path, duration_s=5, tls_keys=True) as java:
            check("a new capture to the same file stops the running one", not left.running)
            java.wait(30)
        print(java)
        ok = not java.errors and java.bytes > 0
        check("java-client capture written without errors", ok, java.errors or java_path)

    events = capture_events(cap)
    if events is not None:
        found = collections.Counter(name for name, _ in events)
        print("events:", dict(found.most_common()))
        tcp = found["tcp.connect"] + found["tcp.reset_sent"] + found["tcp.reset_received"]
        check("capture has TCP events but no tcp.state", tcp > 0 and found["tcp.state"] == 0, found)
        # awk runs sleep 10 times a second: print only its own process events.
        for name, msg in events:
            if (
                name.startswith(("fault.", "capture.", "container.", "threshold."))
                or " awk " in msg
            ):
                print(f"  {name}: {msg}")
        for name in EXPECTED:
            check(f"capture has {name}", found[name] > 0)
        execs = [m for n, m in events if n == "process.exec" and m.startswith("process exec awk ")]
        check("capture has awk's exec with its arguments", any("sprintf" in m for m in execs))
        killed = [m for n, m in events if n == "process.exit" and m.startswith("process exit awk ")]
        check("capture has awk killed by SIGKILL", any(m.endswith("by SIGKILL") for m in killed))

        seen, with_keys, sources = tls_keys(cap)
        check("every handshake has keys from Go", seen > 0 and with_keys == seen == sources["Go"])
        requests = tshark_fields(cap, "http2.headers.method", "http2.headers.method")
        check("capture decrypts tls-client's HTTP/2 requests", len(requests) > 0)

        seen, with_keys, sources = tls_keys(java)
        ok = seen > 0 and with_keys == seen == sources["SSLKEYLOGFILE"]
        check("every java-client handshake has keys from SSLKEYLOGFILE", ok)
        requests = tshark_fields(java, "http2.headers.method", "http2.headers.method")
        check("capture decrypts java-client's HTTP/2 requests", len(requests) > 0)
    return done()


def tshark_fields(cap: Capture, display_filter: str, field: str) -> list[str]:
    """The values of a field in the packets matching a display filter."""
    out = cap.tshark("-Y", display_filter, "-T", "fields", "-e", field,
                     "-E", "occurrence=a", "-E", "aggregator=|")  # fmt: skip
    return [v for line in out.splitlines() for v in line.split("|") if v]


def tls_keys(cap: Capture) -> tuple[int, int, dict[str, int]]:
    """The handshakes seen and with keys in a capture's stop summary, and the keys per source."""
    summary = tshark_fields(cap, 'teletap.event_name == "capture.stop"', "teletap.stop_summary")
    line = next((x for x in summary if x.startswith("tls keys: ")), "")
    print(" ", line)
    m = re.match(r"tls keys: (\d+) handshakes seen, (\d+) with keys \((.*)\)", line)
    if not m:
        return 0, 0, collections.Counter()
    sources = collections.Counter(
        {src: int(n) for n, src in re.findall(r"(\d+) from (\w+)", m.group(3))}
    )
    return int(m.group(1)), int(m.group(2)), sources


def capture_events(cap: Capture) -> list[tuple[str, str]] | None:
    """The events in the capture, read with tshark and the teletap Wireshark plugin, or None."""
    if not shutil.which("tshark"):
        print("no tshark: open the file in Wireshark with skill/wireshark/teletap.lua")
        return None
    out = cap.tshark("-Y", "teletap.event_name", "-T", "fields",
                     "-e", "teletap.event_name", "-e", "teletap.message")  # fmt: skip
    return [tuple(line.split("\t", 1)) for line in out.splitlines() if "\t" in line]


if __name__ == "__main__":
    sys.exit(main())
