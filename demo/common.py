"""Helpers for the demo scripts that are not about teletap: kubectl in namespace demo, and checks.

The scripts run against the kind demo (make cluster deploy demo). Set TELETAP_CONTEXT for another
kubectl context.
"""

import os
import subprocess
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
# The scripts import the driver, teletap_driver, from here.
sys.path.insert(0, os.path.join(ROOT, "skill", "scripts"))

CONTEXT = os.environ.get("TELETAP_CONTEXT", "kind-teletap")
KUBECTL = ["kubectl", "--context", CONTEXT, "-n", "demo"]
failures: list[str] = []
skipped: list[str] = []


def kubectl(*args: str) -> subprocess.CompletedProcess:
    """Runs kubectl in namespace demo and returns the result, also when the command fails."""
    return subprocess.run([*KUBECTL, *args], capture_output=True, text=True)


def run_in(deploy: str, container: str, *cmd: str) -> subprocess.CompletedProcess:
    """Runs a command in a container of a demo deployment, such as curl in client."""
    out = kubectl("exec", f"deploy/{deploy}", "-c", container, "--", *cmd)
    # kubectl adds this line when the command fails.
    lines = out.stderr.splitlines()
    out.stderr = "\n".join(
        x for x in lines if not x.startswith("command terminated with exit code")
    )
    return out


def start_in(deploy: str, container: str, *cmd: str) -> subprocess.Popen:
    """Starts a command in a container of a demo deployment without waiting for it."""
    exec_ = [*KUBECTL, "exec", f"deploy/{deploy}", "-c", container, "--", *cmd]
    return subprocess.Popen(exec_, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def wait_ready() -> None:
    """Waits for the demo pods, such as hog restarting after an OOM kill in another demo."""
    out = kubectl("wait", "--for=condition=Ready", "pod", "--all", "--timeout=120s")
    if out.returncode != 0:
        sys.exit(f"demo pods not ready: {out.stderr.strip()}")


def step(text: str) -> None:
    print(f"\n== {text}")


def check(what: str, ok: bool, detail: object = "") -> None:
    print(f"{'PASS' if ok else 'FAIL'}  {what}" + (f": {detail}" if detail != "" else ""))
    if not ok:
        failures.append(what)


def skip(what: str, why: object) -> None:
    """Reports checks that this environment cannot run. They do not fail the script."""
    print(f"SKIP  {what}: {why}")
    skipped.append(what)


def done() -> int:
    """Prints the skipped and failed checks and returns the exit code."""
    if skipped:
        print(f"\n{len(skipped)} skipped: {', '.join(skipped)}")
    if failures:
        print(f"\n{len(failures)} failed: {', '.join(failures)}")
        return 1
    print("\nall other checks passed" if skipped else "\nall checks passed")
    return 0
