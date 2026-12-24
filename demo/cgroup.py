#!/usr/bin/env python3
"""Cgroup: process events, syscall faults, CPU profiles, and freezing and limiting a container.

client sends HTTP to echo; hog is an idle sidecar of tls-client with a 64 MiB memory limit and an
emptyDir at /data. Each fault is checked in the container's stats, and teletap restores the cgroup
files when the fault goes.
"""

import re
import sys
import time

from common import CONTEXT, check, done, run_in, skip, start_in, step, wait_ready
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
        # hog may have just restarted after an OOM kill.
        tt.wait_running("demo/app=tls-client", "hog")

        step("the disks of hog's mountpoints, which io_max limits")
        print(tt.stats("demo/app=tls-client", "hog", window_s=0, mountpoints="*"))
        row = tt.stats("demo/app=tls-client", "hog", window_s=0, mountpoints="/data")[0]
        device = row.get("filesystems", [{}])[0].get("device")
        check("/data is on a disk", device is not None, device)

        # musl opens files with open on x86_64 and with openat on arm64, which has no open.
        arch = run_in("tls-client", "hog", "uname", "-m").stdout.strip()
        opens = ["open", "openat"] if arch == "x86_64" else ["openat"]

        step("trace a command in hog: its exec, exit and failed syscalls")
        names = ["process.exec", "process.exit", "syscall.error"]
        events = tt.events(
            "demo/app=tls-client", containers="hog", event_names=names, syscalls=opens
        )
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
        check("cat's open fails with ENOENT", any(e.get("errno") == "ENOENT" for e in failed))

        # teletap finds the processes of a container every 2 s: sh sleeps first, so that it is
        # traced before it runs a command, and its commands are traced from their start.
        step("fail opening files in hog's /data with EIO")
        run_in("tls-client", "hog", "sh", "-c", "echo hi > /data/f")
        events = tt.events(
            "demo/app=tls-client", containers="hog", event_names="syscall.error", syscalls=opens
        )
        with tt.set("demo-eio", "demo/app=tls-client", containers="hog",
                    syscall=dict(syscalls=opens, paths="/data/**", errno="EIO")):  # fmt: skip
            out = run_in("tls-client", "hog", "sh", "-c", "sleep 3; cat /data/f")
            traced = tt.get("demo-eio").syscalls()
        events.stop()
        print(out.stderr)
        print(traced)
        print(events.items)
        check("cat fails with an I/O error", out.returncode != 0 and "I/O error" in out.stderr)
        injected = events.where(event_name="syscall.error", command="cat", fault_name="demo-eio")
        check("the failed open is an event of the fault", len(injected) > 0)
        check("the fault counts it", sum(r["failed"] for r in traced) > 0)

        step("delay fsync of hog's /data by 500 ms")
        with tt.set("demo-fsync", "demo/app=tls-client", containers="hog",
                    syscall=dict(syscalls=["fsync", "fdatasync"], paths="/data/**",
                                 delay_ms=500)):  # fmt: skip
            start = time.monotonic()
            dd = "dd if=/dev/zero of=/data/f bs=4k count=1 conv=fsync"
            run_in("tls-client", "hog", "sh", "-c", f"sleep 3; for i in 1 2 3 4; do {dd}; done")
            secs = time.monotonic() - start
            delayed = sum(r["delayed"] for r in tt.get("demo-fsync").syscalls())
        check("4 fsyncs take 2 s more", secs >= 5, f"{secs:.1f} s")
        check("the fault counts 4 delayed calls", delayed == 4, delayed)

        step("hold one fsync of hog's /data until the fault goes")
        names = ["thread.held", "thread.resumed"]
        events = tt.events("demo/app=tls-client", containers="hog", event_names=names)
        with tt.set("demo-hold", "demo/app=tls-client", containers="hog",
                    syscall=dict(syscalls=["fsync", "fdatasync"], paths="/data/**", hold=True,
                                 count=1)):  # fmt: skip
            held_dd = start_in("tls-client", "hog", "sh", "-c", f"sleep 3; {dd}")
            held = events.wait(event_name="thread.held", timeout=15)
            # count=1: a second dd is not held.
            other = run_in("tls-client", "hog", "sh", "-c", f"sleep 3; {dd}")
            traced = tt.get("demo-hold").syscalls()
            still = held_dd.poll() is None
        resumed = events.wait(event_name="thread.resumed")
        events.stop()
        print(traced)
        print(events.items)
        check("dd is held at fsync of /data/f", any(e.get("path") == "/data/f" for e in held))
        holding = [tid for r in traced for tid in r["holding"]]
        check("the fault lists the held thread", [e["tid"] for e in held] == holding, holding)
        check("the held dd waits, a second dd does not", still and other.returncode == 0)
        check("the held dd goes on when the fault goes", held_dd.wait(timeout=10) == 0)
        ms = resumed[0].get("duration_ms", 0) if resumed else 0
        check("it was held for over 3 s", ms > 3000, f"{ms:.0f} ms")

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

        step("pin hog to CPU 0")
        all_cpus = restored["cpus"]
        with tt.set("demo-pin", "demo/app=tls-client", containers="hog", cpuset_cpus="0") as f:
            print(f)
            pinned = tt.stats("demo/app=tls-client", "hog", window_s=0)[0]["cpu"]["cpus"]
        check("hog runs on CPU 0 only", pinned == "0", pinned)
        after = tt.stats("demo/app=tls-client", "hog", window_s=0)[0]["cpu"]["cpus"]
        check("hog runs on all CPUs again", after == all_cpus, f"{all_cpus} -> {pinned} -> {after}")

        step("count the instructions of a fixed loop in hog, free and pinned to 0.2 cores of CPU 0")
        # The burn of the CPU limit step may still run.
        run_in("tls-client", "hog", "pkill", "-f", "while :")

        def loop_work() -> tuple[float, int]:
            """The seconds and instructions of a million rounds of a shell loop in hog."""
            loop = "i=0; while [ $i -lt 1000000 ]; do i=$((i+1)); done"
            with tt.record("demo-perf", "demo/app=tls-client", "hog", interval_s=0.5, ttl_s=60,
                           perf=True) as r:  # fmt: skip
                time.sleep(1)
                start = time.monotonic()
                run_in("tls-client", "hog", "sh", "-c", loop)
                secs = time.monotonic() - start
                time.sleep(1)
                perf = r.summary(fields=["perf"])[0]["perf"]
            print(perf)
            return secs, perf["instructions"]["delta"]

        perf = tt.stats("demo/app=tls-client", "hog", window_s=1, perf=True)[0]["perf"]
        if "no hardware PMU" in perf.get("error", ""):
            skip("instruction counts", perf["error"])
        else:
            free_s, free = loop_work()
            with (
                tt.set("demo-pin", "demo/app=tls-client", containers="hog", cpuset_cpus="0"),
                tt.set("demo-cpu", "demo/app=tls-client", containers="hog", cpu_max_cores=0.2),
            ):
                slow_s, slow = loop_work()
            check(
                "the loop takes 3 times longer",
                slow_s > 3 * free_s,
                f"{free_s:.1f} -> {slow_s:.1f} s",
            )
            change = abs(slow - free) / free * 100
            check("it retires the same instructions", change < 5,
                  f"{free / 1e9:.2f}G -> {slow / 1e9:.2f}G, {change:.1f}%")  # fmt: skip

        step("wait for hog's CPU burn to end with a threshold held for 2 s")
        busy = dict(name="busy", metric="cpu.usage_cores", above=0.5, for_s=2)
        events = tt.events("demo/app=tls-client", containers="hog",
                           event_names=["threshold.crossed", "threshold.cleared"])  # fmt: skip
        with tt.record("demo-busy", "demo/app=tls-client", "hog", interval_s=0.5, ttl_s=60,
                       thresholds=[busy]) as rec:  # fmt: skip
            time.sleep(1)
            rows = rec.samples(pods=["demo/gone", "demo/app=tls-client"])
            check("the name of a gone pod does not hide the other selectors", len(rows) > 0)
            run_in("tls-client", "hog", "timeout", "1", "sh", "-c", "while :; do :; done")
            spike = events.wait(event_name="threshold.crossed", timeout=3)
            start = time.monotonic()
            start_in("tls-client", "hog", "timeout", "5", "sh", "-c", "while :; do :; done")
            crossed = events.wait(event_name="threshold.crossed", timeout=10)
            crossed_s = time.monotonic() - start
            cleared = events.wait(event_name="threshold.cleared", timeout=15)
            cleared_s = time.monotonic() - start
        events.stop()
        print(events.items)
        check("a 1 s burn does not cross", len(spike) == 0, spike)
        check("a 5 s burn crosses after 2 s", len(crossed) == 1 and crossed_s >= 2,
              f"{crossed_s:.1f} s")  # fmt: skip
        check("it clears 2 s after the burn ends", len(cleared) == 1 and cleared_s >= 7,
              f"{cleared_s:.1f} s")  # fmt: skip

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
