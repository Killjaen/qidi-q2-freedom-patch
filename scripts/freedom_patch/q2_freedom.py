"""QIDI Q2 Freedom Patch. Встановлення, перевірка та повернення заводського HMI."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import time

LIB = Path("/usr/local/lib/q2-freedom")
SYSTEM = Path("/etc/systemd/system")
BASE = "q2-freedom-return"
TIMER = BASE + ".timer"
SERVICE = BASE + ".service"
CORE = SYSTEM / "qidi-client.service.d/core.conf"
RUNTIME = Path("/run/q2-freedom")
PENDING = RUNTIME / "return-pending"
PROOF = RUNTIME / "stock-proof"
CORE_SHA = "b3ea0593f94c184ff7f30ff8e04e3491ec02680964d8c62bb98af1966f4cbabb"
HELPER_SHA = "fd5d084bc7be58473d44b2a4569b2335aec17243def0ebfeea4b4241b52c92e9"
CANDIDATE_SHA = "61e1b11f5906256256ac563d423b1086b23e90be76e021f906011872599401ff"
VERSION = "01.01.03.02"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def command(*args, timeout=40):
    return subprocess.check_output(args, text=True, timeout=timeout).strip()


def properties(unit, *fields):
    lines = command("systemctl", "show", "--all", unit, "-p", ",".join(fields))
    return dict(line.split("=", 1) for line in lines.splitlines())


def secure(path, kind):
    info = path.lstat()
    require(path.resolve() == path and kind(info.st_mode) and info.st_uid == 0
            and not info.st_mode & 0o022, "Небезпечний шлях: " + str(path))


def ensure_dir(path):
    path.mkdir(mode=0o700, exist_ok=True)
    secure(path, stat.S_ISDIR)
    require(stat.S_IMODE(path.stat().st_mode) == 0o700, str(path))


def sync_dir(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def publish(path, data, mode=0o644):
    secure(path.parent, stat.S_ISDIR)
    with tempfile.NamedTemporaryFile(dir=path.parent) as temp:
        os.fchmod(temp.fileno(), mode)
        temp.write(data)
        temp.flush()
        os.fsync(temp.fileno())
        os.link(temp.name, path)
    sync_dir(path.parent)


def helper():
    path = LIB / "rollback.py"
    secure(path, stat.S_ISREG)
    source = path.read_bytes()
    require(hashlib.sha256(source).hexdigest() == HELPER_SHA, "SHA скрипта відкату")
    scope = {"__name__": "rollback_library"}
    exec(compile(source, str(path), "exec"), scope)
    return scope


def unit_state(h):
    return properties(h["UNIT"], "DropInPaths", "BindReadOnlyPaths", "LimitCORE",
                      "NRestarts", "ActiveState", "SubState")


def paths_match(h, state, installed):
    drop = h["PERSISTENT_DROPIN"]
    paths = {str(CORE), str(drop)} if installed else {str(CORE)}
    require(set(state["DropInPaths"].split()) == paths and state["LimitCORE"] == "infinity",
            "Конфлікт ефективних drop-in")
    bind = f'{h["CANDIDATE"]}:{h["ORIGINAL"]}'
    accepted = {bind, bind + ":rbind", bind + ":norbind"} if installed else {""}
    require(state["BindReadOnlyPaths"] in accepted, "Неочікувана прив’язка HMI")


def check_compatibility(h):
    require(command("dpkg-query", "-W", "-f=${Version}", "qd-q2-system") == VERSION,
            "Несумісна версія QIDI")
    secure(h["CANDIDATE"], stat.S_ISREG)
    for path, sha in [(h["ORIGINAL"], h["ORIGINAL_SHA"]), (h["CANDIDATE"], CANDIDATE_SHA), (CORE, CORE_SHA)]:
        require(h["digest"](path) == sha, "Невідповідний SHA: " + str(path))


def guard_ready():
    timer = properties(TIMER, "ActiveState", "SubState", "Triggers", "FragmentPath", "DropInPaths",
                       "ActiveEnterTimestampMonotonic", "TimersMonotonic")
    require(timer["ActiveState"] == "active" and timer["SubState"] == "waiting"
            and timer["Triggers"] == SERVICE and not timer["DropInPaths"]
            and timer["FragmentPath"] == str(SYSTEM / TIMER)
            and "OnActiveUSec=30min" in timer["TimersMonotonic"], "Таймер не готовий")
    require(command("systemctl", "is-enabled", TIMER) == "enabled"
            and (SYSTEM / "timers.target.wants" / TIMER).resolve(strict=True) == SYSTEM / TIMER,
            "Автозапуск таймера")
    service = properties(SERVICE, "DropInPaths", "FragmentPath", "ActiveState")
    require(not service["DropInPaths"] and service["FragmentPath"] == str(SYSTEM / SERVICE)
            and service["ActiveState"] == "inactive", "Служба відкату зайнята або змінена")
    remaining = int(timer["ActiveEnterTimestampMonotonic"]) / 1e6 + 1800 - time.monotonic()
    require(remaining > 600, "До відкату залишилося менше десяти хвилин")
    return timer


def install(h):
    check_compatibility(h)
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    secure(PROOF, stat.S_ISREG)
    require(PROOF.read_text().split()[0] == boot and not PENDING.exists(), "Потрібна проба на поточному boot ID")
    guard_ready()
    state = unit_state(h)
    paths_match(h, state, False)
    active = h["members"]()
    require(len(active) == 1 and active[0][1] == h["ORIGINAL_SHA"]
            and state["NRestarts"] == "0" and state["SubState"] == "running", "Потрібен штатний HMI")
    dirs = command("systemd-analyze", "unit-paths").splitlines()
    require(not any(os.path.lexists(Path(d) / "qidi-client.service.d/90-q2-ota.conf") for d in dirs),
            "Знайдено попередній OTA drop-in")
    require(h["idle"](), "Принтер зайнятий")
    publish(h["PERSISTENT_DROPIN"], h["EXPECTED_CONF"])
    try:
        command("systemctl", "daemon-reload")
        paths_match(h, unit_state(h), True)
        guard_ready()
        require(h["idle"](), "Принтер зайнятий перед запуском")
        command("systemctl", "restart", h["UNIT"], timeout=180)
        for _ in range(25):
            active = h["members"]()
            if len(active) == 1 and active[0][1] == CANDIDATE_SHA:
                print(json.dumps({"pid_sha": active}), flush=True)
                return
            time.sleep(1)
        raise RuntimeError("Не підтверджено SHA активного кандидата")
    except BaseException:
        command("systemctl", "start", "--no-block", SERVICE)
        raise


def restore(h, automatic):
    drop = h["PERSISTENT_DROPIN"]
    require(not os.path.lexists(h["RUNTIME_DROPIN"]), "Конфлікт тимчасового drop-in")
    require(h["digest"](h["ORIGINAL"]) == h["ORIGINAL_SHA"] and h["digest"](CORE) == CORE_SHA,
            "Перевірте заводський ELF та core.conf")
    if os.path.lexists(drop):
        secure(drop, stat.S_ISREG)
        require(drop.read_bytes() == h["EXPECTED_CONF"], "Сторонній drop-in")
        if not PENDING.exists():
            publish(PENDING, b"pending\n", 0o600)
        drop.unlink()
        sync_dir(drop.parent)
    if PENDING.exists():
        # Вибір штатного ELF для нового запуску незалежний від Moonraker.
        command("systemctl", "daemon-reload")
        paths_match(h, unit_state(h), False)
        ensure_dir(h["LOCK_DIR"])
        h["rollback"](persistent=True)
        PENDING.unlink()
    paths_match(h, unit_state(h), False)
    active = h["members"]()
    require(len(active) == 1 and active[0][1] == h["ORIGINAL_SHA"], "Не підтверджено заводський процес")
    if automatic:
        proof = (Path("/proc/sys/kernel/random/boot_id").read_text().strip() + " " + str(active[0][0])).encode()
        if not PROOF.exists():
            publish(PROOF, proof, 0o600)
    print(json.dumps({"stock": active, "automatic": automatic}), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("status", "install", "uninstall", "guard"))
    action = parser.parse_args().action
    h = helper()
    if action == "status":
        check_compatibility(h)
        print(json.dumps({"members": h["members"](), "unit": unit_state(h),
                          "timer": properties(TIMER, "UnitFileState", "SubState", "TimersMonotonic"),
                          "return_pending": PENDING.exists()}))
        return
    require(os.geteuid() == 0, "Потрібен root")
    ensure_dir(RUNTIME)
    with (RUNTIME / "operation.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if action == "install":
            install(h)
        else:
            restore(h, action == "guard")


if __name__ == "__main__":
    main()

