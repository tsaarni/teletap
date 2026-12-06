#!/usr/bin/env python3
"""Make a sample teletap capture from the kind demo (make cluster deploy demo)."""

import argparse
import collections
import contextlib
import os
import shutil
import subprocess
import sys
import time

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(ROOT, "skill", "scripts"))
from teletap_driver import Teletap  # noqa: E402

SLOW, RESET, HOG = "sample-slow-dns", "sample-reset", "sample-hog"
# Grows a string by 1 MiB every 0.1 s until the OOM killer stops it.
RAMP = 'BEGIN { while (1) { s = s sprintf("%1048576s", ""); system("sleep 0.1") } }'


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("output", nargs="?", default="sample.pcapng", help="pcapng file to write")
    p.add_argument("--context", default="kind-teletap", help="kubectl context")
    args = p.parse_args()
    path = os.path.abspath(args.output)

    with Teletap(args.context) as tt:
        # Separate peers: each packet gets only the first matching fault.
        tt.set(SLOW, "demo/app=tls-client", "kube-system/kube-dns", delay_ms=5)
        mem = dict(name="mem", metric="memory.limit_utilization_pct", above=30)
        tt.record(HOG, "demo/app=tls-client", "hog", interval_s=0.5, ttl_s=60, thresholds=[mem])
        try:
            cap = tt.pcap("demo/app=tls-client", path, duration=20, tls_keys=True)
            # The hog sidecar crosses the threshold, is OOM-killed and restarts; traffic goes on.
            kubectl = ["kubectl", "--context", args.context, "-n", "demo"]
            hog = ["exec", "deploy/tls-client", "-c", "hog", "--", "awk", RAMP]
            subprocess.Popen(kubectl + hog, stderr=subprocess.DEVNULL)
            time.sleep(5)
            print(tt.set(RESET, "demo/app=tls-client", "demo/echo",
                         connections_pct=50, after_bytes=1750, close="reset"))  # fmt: skip
            time.sleep(5)
            tt.delete(RESET)
            cap.wait(timeout=30)
        finally:
            for name in (RESET, SLOW):
                with contextlib.suppress(Exception):
                    tt.delete(name)
            with contextlib.suppress(Exception):
                tt.delete_recording(HOG)
        print(cap)
    print(f"wrote {path}")
    summary(path)
    if cap.errors:
        print(f"errors: {cap.errors}", file=sys.stderr)
        return 1
    return 0


def summary(path: str) -> None:
    """Print the events in the capture with tshark and the teletap Wireshark plugin."""
    tshark = shutil.which("tshark")
    if not tshark:
        print("no tshark: open the file in Wireshark with skill/wireshark/teletap.lua")
        return
    cmd = [tshark, "-r", path]
    plugins = subprocess.run([tshark, "-G", "plugins"], capture_output=True, text=True).stdout
    if "teletap.lua" not in plugins:
        cmd += ["-X", "lua_script:" + os.path.join(ROOT, "skill", "wireshark", "teletap.lua")]
    cmd += ["-Y", "teletap.event_name", "-T", "fields"]
    cmd += ["-e", "teletap.event_name", "-e", "teletap.message"]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    events = [line.split("\t", 1) for line in out.splitlines() if "\t" in line]
    print("events:", dict(collections.Counter(name for name, _ in events).most_common()))
    for name, msg in events:
        if name.startswith(("fault.", "capture.", "container.", "threshold.")):
            print(f"  {name}: {msg}")


if __name__ == "__main__":
    sys.exit(main())
