#!/usr/bin/env python3
"""Make a sample teletap capture from the kind demo (make cluster deploy demo).

Captures the demo's HTTPS client (demo/app=tls-client, a new TLS connection to demo/echo
twice a second) for 15 s with its TLS keys embedded. From 5 s to 10 s an injected fault
resets half of the client's connections to demo/echo after the TLS handshake (at ~1750 bytes
sent, where the HTTP/2 request goes). The capture then holds decryptable HTTP/2, the
resets, the TCP events and the fault being installed and removed.

    python3 demo/sample.py [output.pcapng] [--context kind-teletap]

Open it in Wireshark: it decrypts the TLS by itself (the keys are in the file, so treat it
as secret). For the teletap events and comments as fields, add the plugin:
    wireshark -X lua_script:wireshark/teletap.lua sample.pcapng
or copy wireshark/teletap.lua to the personal Lua plugins folder.
"""

import argparse
import os
import sys
import time

sys.path.insert(
    0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "skill", "scripts")
)
from teletap_driver import Teletap  # noqa: E402

FAULT = "sample-reset"


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("output", nargs="?", default="sample.pcapng", help="pcapng file to write")
    p.add_argument("--context", default="kind-teletap", help="kubectl context")
    args = p.parse_args()
    path = os.path.abspath(args.output)

    with Teletap(args.context) as tt:
        cap = tt.pcap("demo/app=tls-client", path, duration=15, tls_keys=True)
        try:
            time.sleep(5)
            print(tt.set(FAULT, "demo/app=tls-client", "demo/echo",
                         connections_pct=50, after_bytes=1750, close="reset"))  # fmt: skip
            time.sleep(5)
        finally:
            try:
                print(tt.delete(FAULT))
            except Exception as e:
                print(f"removing fault {FAULT}: {e}", file=sys.stderr)
        cap.wait(timeout=30)
        print(cap)
        stats = cap.stats() or {}
        for k in ("received", "kernel_drops", "written", "user_drops"):
            print(f"{k}: {stats.get(k)}")
        for c in stats.get("comments", []):
            print(f"  {c}")
        packets = cap.packets()
        events = packets.where(proto="event")
        resets = packets.where(flags=lambda f: "R" in (f or ""))
        print(f"{len(packets)} records: {len(events)} events, {len(resets)} TCP resets")
        for e in events.where(info=lambda i: "injected fault" in (i or "")):
            print(f"  {e['info']}")
    print(f"wrote {path}")
    if cap.errors:
        print(f"errors: {cap.errors}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
