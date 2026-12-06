"""QIDI Q2 Freedom Patch command line for the printer's Linux shell."""
import argparse
import fcntl
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from scripts import patch_q2_ota as generator
from scripts import rollback_q2_ota_trial as rollback
from scripts.freedom_patch import install_final as final
from scripts.freedom_patch import q2_freedom as q

TRIAL = q.LIB / "trial-installed"
SHA256 = {
    "scripts/rollback_q2_ota_trial.py": q.HELPER_SHA,
    "scripts/freedom_patch/q2_freedom.py": final.MODULE_SHA,
    "scripts/freedom_patch/q2-freedom-return.service": final.SERVICE_SHA,
    "scripts/freedom_patch/q2-freedom-return.timer": final.TIMER_SHA,
    "scripts/freedom_patch/install_final.py": "d7636bbb3f0f31516a0876aac9a43d2d56bf0ec9b23d87728287fa5c6f6227cc",
    "scripts/patch_q2_ota.py": "ac0a8f0c50217eb1149209c563353ff28004e5adffbb95e8e32a80d0f46488e8",
}
PROBE = Path("/run/systemd/system") / (q.TIMER + ".d") / "90-freedom-probe.conf"
PROBE_DATA = b"[Timer]\nOnActiveSec=\nOnActiveSec=8s\n"


def fingerprints():
    for name, sha in SHA256.items():
        q.require(rollback.digest(ROOT / name) == sha, "Unexpected package source: " + name)
    q.require(q.command("dpkg-query", "-W", "-f=${Version}", "qd-q2-system") == q.VERSION,
              "Unsupported QIDI firmware")
    for path, sha in [(rollback.ORIGINAL, generator.STOCK), (q.CORE, q.CORE_SHA)]:
        q.require(rollback.digest(path) == sha, "Unsupported SHA-256: " + str(path))


def idle():
    firmware_process = re.compile(r"swupdate|rkupdate|update_engine|updateFirmware|^flashcp$|^rkdeveloptool$", re.I)
    q.require(rollback.idle() and not any(firmware_process.search(name)
              for name in q.command("ps", "-e", "-o", "comm=").splitlines()),
              "Print, heater, Box, or firmware activity detected")


def stock_ready():
    fingerprints()
    idle()
    h = vars(rollback)
    q.paths_match(h, q.unit_state(h), False)
    members = rollback.members()
    state = q.unit_state(h)
    q.require(len(members) == 1 and members[0][1] == generator.STOCK
              and state["NRestarts"] == "0" and state["SubState"] == "running", "Healthy factory HMI required")
    dirs = q.command("systemd-analyze", "unit-paths").splitlines()
    q.require(not any(os.path.lexists(Path(d) / "qidi-client.service.d" / rollback.PERSISTENT_DROPIN.name)
                      for d in dirs), "Existing OTA drop-in")
    return members


def accept_file(path, data):
    if not os.path.lexists(path):
        q.publish(path, data)
    q.secure(path, stat.S_ISREG)
    q.require(path.read_bytes() == data, "Unexpected file: " + str(path))


def stage():
    for path in (q.LIB, rollback.CANDIDATE.parent):
        path.mkdir(mode=0o755, exist_ok=True)
        q.secure(path, stat.S_ISDIR)
    for source, dest in (
        ("scripts/rollback_q2_ota_trial.py", q.LIB / "rollback.py"),
        ("scripts/freedom_patch/q2_freedom.py", q.LIB / "q2_freedom.py"),
        ("scripts/freedom_patch/install_final.py", q.LIB / "install_final.py"),
        ("scripts/freedom_patch/" + q.SERVICE, q.SYSTEM / q.SERVICE),
        ("scripts/freedom_patch/" + q.TIMER, q.SYSTEM / q.TIMER),
    ):
        accept_file(dest, (ROOT / source).read_bytes())
    if not os.path.lexists(rollback.CANDIDATE):
        with tempfile.TemporaryDirectory(dir=rollback.CANDIDATE.parent) as scratch:
            staged = Path(scratch) / "qidiclient"
            generator.write_copy(rollback.ORIGINAL, staged)
            staged.chmod(0o755)
            os.link(staged, rollback.CANDIDATE)
        q.sync_dir(rollback.CANDIDATE.parent)
    q.check_compatibility(vars(rollback))
    q.command("systemd-analyze", "verify", str(q.SYSTEM / q.TIMER), str(q.SYSTEM / q.SERVICE))
    q.command("systemctl", "daemon-reload")


def probe(members):
    for unit in (q.SERVICE, q.TIMER):
        state = q.properties(unit, "FragmentPath", "DropInPaths")
        q.require(state == {"FragmentPath": str(q.SYSTEM / unit), "DropInPaths": ""},
                  "Unexpected systemd overrides")
    q.require(q.properties(q.SERVICE, "ActiveState")["ActiveState"] == "inactive", "Rollback in progress")
    q.ensure_dir(q.RUNTIME)
    if os.path.lexists(q.PROOF):
        q.secure(q.PROOF, stat.S_ISREG)
        q.PROOF.unlink()
    PROBE.parent.mkdir(mode=0o755, exist_ok=True)
    q.publish(PROBE, PROBE_DATA)
    try:
        q.command("systemctl", "daemon-reload")
        q.command("systemctl", "enable", q.TIMER)
        q.command("systemctl", "restart", q.TIMER)
        start = time.monotonic()
        for _ in range(40):
            state = q.properties(q.SERVICE, "ActiveState", "ExecMainExitTimestampMonotonic", "Result")
            if state["ActiveState"] == "inactive" and int(state["ExecMainExitTimestampMonotonic"] or 0) > start * 1e6:
                q.require(state["Result"] == "success", "Rollback service probe failed")
                break
            time.sleep(1)
        else:
            raise RuntimeError("Rollback service probe did not finish")
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        q.require(q.PROOF.read_text().split() == [boot, str(members[0][0])]
                  and rollback.members() == members, "Factory HMI changed during probe")
    finally:
        q.require(PROBE.read_bytes() == PROBE_DATA, "Unexpected probe file")
        PROBE.unlink()
        q.command("systemctl", "daemon-reload")
    q.command("systemctl", "restart", q.TIMER)
    q.guard_ready()


def installed(action):
    final.load_installed()
    subprocess.run(["/usr/bin/python3", "-I", "-B", str(q.LIB / "q2_freedom.py"), action], check=True, timeout=240)


def confirm_candidate():
    h = q.helper()
    state = q.unit_state(h)
    q.paths_match(h, state, True)
    members = rollback.members()
    q.require(len(members) == 1 and members[0][1] == generator.CANDIDATE
              and state["NRestarts"] == "0" and state["SubState"] == "running", "Candidate HMI failed")
    q.check_compatibility(h)
    idle()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "install", "finalize", "status", "remove", "recover"))
    action = parser.parse_args().action
    q.require(os.geteuid() == 0, "Run with sudo from the printer's Linux shell")
    if action == "check":
        fingerprints()
        print("Firmware and factory file SHA-256 checks passed")
        return
    if action == "recover":
        q.command("systemctl", "start", "--no-block", q.SERVICE)
        print("Rollback requested. Check the service journal and status.")
        return
    q.ensure_dir(q.RUNTIME)
    with (q.RUNTIME / "release.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if action == "install":
            members = stock_ready()
            stage()
            probe(members)
            idle()
            try:
                installed("install")
                confirm_candidate()
                accept_file(TRIAL, b"guarded trial installed\n")
            except Exception:
                q.command("systemctl", "start", "--no-block", q.SERVICE)
                raise
        elif action == "finalize":
            stock_ready()
            q.secure(TRIAL, stat.S_ISREG)
            q.require(TRIAL.read_bytes() == b"guarded trial installed\n", "No guarded trial recorded")
            timer = q.properties(q.TIMER, "SubState", "LastTriggerUSec")
            q.require(timer["SubState"] == "elapsed" and timer["LastTriggerUSec"], "Wait for automatic rollback")
            q.require(rollback.digest(q.LIB / "install_final.py") ==
                      SHA256["scripts/freedom_patch/install_final.py"], "Final installer SHA-256 mismatch")
            try:
                subprocess.run(["/usr/bin/python3", "-I", "-B", str(q.LIB / "install_final.py"), "activate"],
                               check=True, timeout=240)
                confirm_candidate()
            except Exception:
                q.command("systemctl", "start", "--no-block", q.SERVICE)
                raise
        elif action == "remove":
            idle()
            installed("uninstall")
            q.command("systemctl", "disable", "--now", q.TIMER)
            if os.path.lexists(TRIAL):
                q.secure(TRIAL, stat.S_ISREG)
                q.require(TRIAL.read_bytes() == b"guarded trial installed\n", "Unknown trial marker")
                TRIAL.unlink()
        else:
            installed("status")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as exc:
        raise SystemExit(str(exc))

