"""Локально підготовлений засіб для погодженого випробування Q2 на Debian 11."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import time
import urllib.parse
import urllib.request

UNIT = "qidi-client.service"
ORIGINAL = Path("/home/qidi/QIDI_Client/bin/qidiclient")
RUNTIME_DROPIN = Path("/run/systemd/system/qidi-client.service.d/90-q2-ota.conf")
PERSISTENT_DROPIN = Path("/etc/systemd/system/qidi-client.service.d/90-q2-ota.conf")
CANDIDATE = Path("/usr/local/lib/q2-ota/qidiclient")
ORIGINAL_SHA = "c222bb9c77df6fe714e974f915834841be96c291bb75d44cd6f4d371e174f423"
EXPECTED_CONF = f"[Service]\nBindReadOnlyPaths={CANDIDATE}:{ORIGINAL}\n".encode("ascii")
LOCK_DIR = Path("/run/q2-ota-trial")


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def members():
    """У Q2 є уніфікована ієрархія cgroup v2. Включити дочірні cgroup."""
    control = subprocess.check_output(
        ["systemctl","show",UNIT,"--property=ControlGroup","--value"], text=True, timeout=5).strip()
    if not control.startswith("/") or ".." in Path(control).parts or not control.endswith("/"+UNIT):
        return []
    root = Path("/sys/fs/cgroup") / control.lstrip("/")
    found = []
    for group in root.rglob("cgroup.procs"):
        for pid in group.read_text().split():
            exe = Path("/proc") / pid / "exe"
            try:
                if Path(os.readlink(exe).removesuffix(" (deleted)")).name == "qidiclient":
                    found.append((int(pid), digest(exe)))
            except FileNotFoundError:
                continue
    return sorted(set(found))


def query_objects(fields):
    url = "http://localhost:7125/printer/objects/query?" + urllib.parse.urlencode(fields)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=4) as resp:
        return json.load(resp)["result"]["status"]


def idle():
    heaters = query_objects({"heaters": "available_heaters"})["heaters"]["available_heaters"]
    data = query_objects({
        "heaters": "available_heaters", "print_stats": "state", "virtual_sdcard": "is_active",
        "idle_timeout": "state", "multi_color_controller": "operation,task,box_count",
        "box_extras": "is_tool_change", **{heater: "target" for heater in heaters},
    })
    required = {"extruder", "heater_bed", "heater_generic chamber"}
    for index in range(1, data["multi_color_controller"]["box_count"] + 1):
        required.add(f"heater_generic heater_box{index}")
    op = data["multi_color_controller"]["operation"]
    task = data["multi_color_controller"]["task"]
    return (data["print_stats"]["state"] in {"standby","complete","cancelled"}
            and data["virtual_sdcard"]["is_active"] is False and data["idle_timeout"]["state"] in {"Idle","Ready"}
            and op["operate_state"] == op["box_button_state"] == data["box_extras"]["is_tool_change"] == 0
            and not any(task[k] for k in ("current_queue","current_step","flow_id","is_paused"))
            and required.issubset(heaters) and set(heaters) == set(data["heaters"]["available_heaters"])
            and all(data[k]["target"] == 0 for k in heaters))


def rollback(persistent=False):
    if os.geteuid() != 0:
        raise SystemExit("Для відкату потрібен root")
    mode = LOCK_DIR.lstat()
    if not stat.S_ISDIR(mode.st_mode) or mode.st_uid != 0 or mode.st_mode & 0o077:
        raise SystemExit("Потрібен підготовлений root-каталог /run/q2-ota-trial з режимом 0700")
    with (LOCK_DIR/"rollback.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        target, other = (PERSISTENT_DROPIN, RUNTIME_DROPIN) if persistent else (RUNTIME_DROPIN, PERSISTENT_DROPIN)
        if any(p.parent.resolve() != p.parent for p in (target, other)) or os.path.lexists(other):
            raise SystemExit(f"Конфлікт шляхів drop-in. Перевірте {target} та {other}")
        if digest(ORIGINAL) != ORIGINAL_SHA:
            raise SystemExit("Хеш штатного ELF не збігається")
        if not idle():
            raise SystemExit("Принтер, нагрівачі або Box зайняті. Потрібен контроль оператором")
        if os.path.lexists(target):
            info = target.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or target.read_bytes() != EXPECTED_CONF:
                raise SystemExit("Невідомий drop-in. Вміст збережено")
            target.unlink()
        subprocess.run(["systemctl","daemon-reload"],check=True,timeout=30)
        props = subprocess.check_output(
            ["systemctl", "show", "--all", UNIT, "-p", "DropInPaths", "-p", "BindReadOnlyPaths"], text=True, timeout=5)
        effective = dict(line.split("=", 1) for line in props.splitlines())
        if effective["BindReadOnlyPaths"] or any(Path(p).name == target.name for p in effective["DropInPaths"].split()):
            raise SystemExit("systemd ще бачить прив’язку або однойменний drop-in. Перезапуск зупинено")
        current = members()
        if len(current) != 1 or current[0][1] != ORIGINAL_SHA:
            if not idle():
                raise SystemExit("Drop-in знято. Рестарт відкладено до підтвердженого простою")
            subprocess.run(["systemctl","restart",UNIT],check=True,timeout=180)
        for _ in range(15):
            current = members()
            if len(current) == 1 and current[0][1] == ORIGINAL_SHA:
                print("Штатний ELF підтверджено", current[0][0], ORIGINAL_SHA)
                return
            time.sleep(1)
        raise SystemExit("Штатний процес не підтвердився. Перевірте unit і журнал через SSH")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("status", "rollback", "rollback-persistent"))
    args = parser.parse_args()
    if args.mode == "status":
        print(json.dumps(members()))
    else:
        rollback(persistent=args.mode == "rollback-persistent")
