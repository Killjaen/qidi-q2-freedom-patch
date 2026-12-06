"""Фінальна активація QIDI Q2 Freedom Patch після приймання автоматичного відкату."""
import argparse
import fcntl
import hashlib
from pathlib import Path
import runpy
import stat
import time

MODULE = Path("/usr/local/lib/q2-freedom/q2_freedom.py")
MODULE_SHA = "64a5335da0597b29926534fc10e2e93b08e27a316e5d3897706193c3c61a70cb"
SERVICE_SHA = "48b80ddfe1ef8efb13292da036c4ca039e87c2e204359d4c856bc49dc67195f0"
TIMER_SHA = "f9f4198bf1e502f2e59f799475e736f2df06bdad0a45aab6fa28782955782923"


def load_installed():
    info = MODULE.lstat()
    if MODULE.resolve() != MODULE or not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise RuntimeError("Невідомий шлях встановленого скрипта")
    if hashlib.sha256(MODULE.read_bytes()).hexdigest() != MODULE_SHA:
        raise RuntimeError("SHA встановленого скрипта змінився")
    return runpy.run_path(str(MODULE))


def verify_guard(q, h):
    properties, require = q["properties"], q["require"]
    for unit, sha in [(q["SERVICE"], SERVICE_SHA), (q["TIMER"], TIMER_SHA)]:
        path = q["SYSTEM"] / unit
        q["secure"](path, stat.S_ISREG)
        state = properties(unit, "FragmentPath", "DropInPaths")
        require(state == {"FragmentPath": str(path), "DropInPaths": ""} and h["digest"](path) == sha,
                "Змінився unit " + unit)
    service = properties(q["SERVICE"], "ActiveState", "Result", "ExecMainStatus")
    require(service == {"ActiveState": "inactive", "Result": "success", "ExecMainStatus": "0"},
            "Служба відкату зайнята або завершилася з помилкою")
    return properties(q["TIMER"], "ActiveState", "SubState", "UnitFileState")


def preflight(q, h):
    q["check_compatibility"](h)
    q["paths_match"](h, q["unit_state"](h), False)
    members = h["members"]()
    q["require"](len(members) == 1 and members[0][1] == h["ORIGINAL_SHA"] and h["idle"]()
                 and not q["PENDING"].exists() and not h["PERSISTENT_DROPIN"].is_symlink(),
                 "Потрібні заводський HMI, простій і завершений відкат")
    timer = verify_guard(q, h)
    q["require"](timer in (
        {"ActiveState": "active", "SubState": "elapsed", "UnitFileState": "enabled"},
        {"ActiveState": "inactive", "SubState": "dead", "UnitFileState": "disabled"},
    ), "Потрібен завершений або раніше вимкнений таймер")


def activate(q, h):
    require, command = q["require"], q["command"]
    q["ensure_dir"](q["RUNTIME"])
    with (q["RUNTIME"] / "operation.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        preflight(q, h)
        command("systemctl", "disable", "--now", q["TIMER"])
        preflight(q, h)
        require(verify_guard(q, h) == {"ActiveState": "inactive", "SubState": "dead", "UnitFileState": "disabled"},
                "Таймер досі може спрацювати")
        target = h["PERSISTENT_DROPIN"]
        q["publish"](target, h["EXPECTED_CONF"])
        try:
            command("systemctl", "daemon-reload")
            q["paths_match"](h, q["unit_state"](h), True)
            require(h["idle"](), "Принтер зайнятий перед запуском")
            command("systemctl", "restart", h["UNIT"], timeout=180)
            for _ in range(25):
                members = h["members"]()
                if len(members) == 1 and members[0][1] == q["CANDIDATE_SHA"]:
                    state = q["unit_state"](h)
                    require(state["NRestarts"] == "0" and state["SubState"] == "running", "Помилка запуску HMI")
                    print(members[0][0], members[0][1], flush=True)
                    return
                time.sleep(1)
            raise RuntimeError("SHA активного HMI не підтвердився")
        except BaseException:
            command("systemctl", "start", "--no-block", q["SERVICE"])
            raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("check", "activate"))
    mode = parser.parse_args().mode
    q = load_installed()
    h = q["helper"]()
    if mode == "activate":
        activate(q, h)
    else:
        preflight(q, h)
        print("Заводський HMI, сумісність і готовність служби відкату підтверджено")

