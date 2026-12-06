#!/usr/bin/env python3
"""Cgroup: process events, CPU profiles, and freezing a container and limiting its resources.

client sends HTTP to echo; hog is an idle sidecar of tls-client with a 64 MiB memory limit and an
emptyDir at /data. Each fault is checked in the container's stats, and teletap restores the cgroup
files when the fault goes.
"""

import re
import sys
import time

from common import CONTEXT, check, done, run_in, start_in, step, wait_ready
from teletap_driver import Teletap

MIB = 1 << 20


def write_mib_per_s() -> float:
    """Writes 4 MiB to hog's /data past the page cache and returns the rate."""
    dd = ["dd", "if=/dev/zero", "of=/data/t", "bs=1M", "count=4", "oflag=direct"]
    out = run_in("tls-client", "hog", *dd)
    secs = float(re.search(r"copied, ([\d.]+) seconds", out.stderr).group(1))
    return round(4 / max(secs, 1e-6), 1)


def main() -> int:
    wait_ready()
    with Teletap(CONTEXT) as tt:
        step("the disks of hog's mountpoints, which io_max limits")
        print(tt.stats("demo/app=tls-client", "hog", window_s=0, mountpoints="*"))
        row = tt.stats("demo/app=tls-client", "hog", window_s=0, mountpoints="/data")[0]
        device = row.get("filesystems", [{}])[0].get("device")
        check("/data is on a disk", device is not None, device)

        step("trace a command in hog: its exec, exit and failed syscalls")
        names = ["process.exec", "process.exit", "syscall.error"]
        events = tt.events(
            "demo/app=tls-client", containers="hog", event_names=names, syscalls="openat"
        )
        time.sleep(1)
        run_in("tls-client", "hog", "cat", "/no/such/file")
        exits = events.wait(event_name="process.exit", command="cat")
        failed = events.wait(event_name="syscall.error", command="cat")
        events.stop()
        print(events.items)
        execs = events.where(event_name="process.exec")
        check(
            "cat's exec has its arguments",
            any(e.get("args") == ["cat", "/no/such/file"] for e in execs),
        )
        check("cat exits with code 1", any(e.get("exit_code") == 1 for e in exits))
        check("cat's openat fails with ENOENT", any(e.get("errno") == "ENOENT" for e in failed))

        step("freeze client: its processes stop, then go on")
        with tt.set("demo-freeze", "demo/app=client", freeze=True):
            frozen = tt.stats("demo/app=client", window_s=2)[0]["cpu"]["usage_cores"]
            check("frozen client uses no CPU", frozen == 0, frozen)
        after = tt.stats("demo/app=client", window_s=2)[0]["cpu"]["usage_cores"]
        check("client runs again", after > 0, after)

        step("profile a CPU burn in hog and the Go code of tls-client")
        start_in("tls-client", "hog", "timeout", "5", "sh", "-c", "while :; do :; done")
        time.sleep(1)
        burn = tt.profile("demo/app=tls-client", "hog", duration_s=3, processes="sh")
        print(burn)
        cores = burn[0]["usage_cores"] if burn else 0
        check("the shell loop uses one core", 0.8 <= cores <= 1.1, cores)
        go = tt.profile("demo/app=tls-client", "tls-client", duration_s=3, frequency_hz=999)
        print(go)
        print(go[0]["functions"][:5] if go else "")
        unresolved = go[0]["unresolved_pct"] if go else None
        check("Go frames are named", unresolved is not None and unresolved < 5, f"{unresolved}%")
        time.sleep(1)

        step("burn CPU in hog, then limit it to 0.2 cores")
        start_in("tls-client", "hog", "timeout", "12", "sh", "-c", "while :; do :; done")
        time.sleep(1)
        before = tt.stats("demo/app=tls-client", "hog", window_s=2)[0]["cpu"]
        with (
            tt.set("demo-cpu", "demo/app=tls-client", containers="hog", cpu_max_cores=0.2),
            tt.set("demo-cpu-all", "demo/app=tls-client", cpu_max_cores=0.5) as all_,
        ):
            print(all_)
            held = tt.get("demo-cpu-all").cgroups().where(container="hog")
            print(held)
            by = held[0].get("held_by") if held else None
            check("hog's cpu.max is held by the first fault", by == "demo-cpu", by)
            during = tt.stats("demo/app=tls-client", "hog", window_s=2)[0]["cpu"]
        check("hog is limited to 0.2 cores", during["usage_cores"] <= 0.22 < before["usage_cores"],
              f"{before['usage_cores']} -> {during['usage_cores']} cores")  # fmt: skip
        check("hog is throttled", during["throttled_pct"] > 50, f"{during['throttled_pct']}%")
        restored = tt.stats("demo/app=tls-client", "hog", window_s=0)[0]["cpu"]
        check("cpu.max is restored", "limit_cores" not in restored)

        step("limit writes to hog's /data to 1 MiB/s")
        before = write_mib_per_s()
        with tt.set("demo-io", "demo/app=tls-client", containers="hog",
                    io_max=dict(mountpoints="/data", write_bytes_per_s=MIB)) as f:  # fmt: skip
            print(f)
            during = write_mib_per_s()
        after = write_mib_per_s()
        check("writes slow to 1 MiB/s", during <= 1.2 and before > 10 * during,
              f"{before} -> {during} -> {after} MiB/s")  # fmt: skip
        check("writes are fast again", after > 10 * during)

        step("set hog's memory limit below its usage: the OOM killer runs at once")
        events = tt.events("demo/app=tls-client", containers="hog")
        with tt.set(
            "demo-oom", "demo/app=tls-client", containers="hog", memory_max_bytes=256 << 10
        ):
            killed = events.wait(event_name="container.oom_kill")
            exited = events.wait(event_name="container.exit")
        events.stop()
        print(events.items)
        check("hog is OOM-killed", len(killed) > 0)
        check("hog exits OOMKilled", any(e.get("reason") == "OOMKilled" for e in exited))
        sigkill = events.where(event_name="process.exit", signal="SIGKILL")
        check("hog's process ends by SIGKILL", len(sigkill) > 0)
    wait_ready()
    return done()


if __name__ == "__main__":
    sys.exit(main())
