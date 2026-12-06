"""Перевірки відкату на ПК. systemd, Moonraker та права root змодельовані."""
from contextlib import ExitStack
import importlib.util
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "rollback_q2_ota_trial.py"
spec = importlib.util.spec_from_file_location("q2_trial", SCRIPT)
trial = importlib.util.module_from_spec(spec)
with ExitStack() as imports:
    if os.name == "nt":
        imports.enter_context(patch.dict(sys.modules, fcntl=MagicMock()))
    spec.loader.exec_module(trial)


class RollbackTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        local = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.run_conf = local / "run" / trial.RUNTIME_DROPIN.name
        self.etc_conf = local / "etc" / trial.PERSISTENT_DROPIN.name
        for path in (self.run_conf, self.etc_conf):
            path.parent.mkdir()
        self.core = self.etc_conf.with_name("core.conf")
        self.core.write_bytes(b"[Service]\nLimitCORE=infinity\n")
        stock = local / "original"
        stock.write_bytes(b"factory")
        self.stock_sha = trial.digest(stock)
        stack.enter_context(patch.multiple(trial, RUNTIME_DROPIN=self.run_conf,
            PERSISTENT_DROPIN=self.etc_conf, LOCK_DIR=local, ORIGINAL=stock, ORIGINAL_SHA=self.stock_sha))
        stack.enter_context(patch.object(os, "geteuid", return_value=0, create=True))
        actual_lstat = Path.lstat

        def local_lstat(path):
            info = actual_lstat(path)
            if path in (local, self.run_conf, self.etc_conf):
                return SimpleNamespace(st_mode=stat.S_IFMT(info.st_mode) | (0o700 if path == local else 0o644), st_uid=0)
            return info

        stack.enter_context(patch.object(Path, "lstat", local_lstat))
        self.idle = stack.enter_context(patch.object(trial, "idle", return_value=True))
        self.run = stack.enter_context(patch.object(trial.subprocess, "run"))
        self.props = stack.enter_context(patch.object(trial.subprocess, "check_output",
            return_value=f"DropInPaths={self.core}\nBindReadOnlyPaths=\n"))
        self.stock = [(123, self.stock_sha)]
        self.members = stack.enter_context(patch.object(trial, "members", return_value=self.stock))
        self.addCleanup(self.check_core)

    def check_core(self):
        self.assertEqual(self.core.read_bytes(), b"[Service]\nLimitCORE=infinity\n")

    def test_runtime_then_retry(self):
        self.run_conf.write_bytes(trial.EXPECTED_CONF)
        self.members.side_effect = [[(122, "candidate")], self.stock, self.stock, self.stock]
        trial.rollback()
        trial.rollback()
        self.assertFalse(self.run_conf.exists())
        self.assertEqual([call.args[0][1] for call in self.run.call_args_list], ["daemon-reload", "restart", "daemon-reload"])

    def test_runtime_refuses_permanent_file(self):
        self.etc_conf.write_bytes(trial.EXPECTED_CONF)
        with self.assertRaises(SystemExit):
            trial.rollback()
        self.assertEqual(self.etc_conf.read_bytes(), trial.EXPECTED_CONF)
        self.run.assert_not_called()

    def test_both_modes_refuse_conflict(self):
        for path in (self.run_conf, self.etc_conf):
            path.write_bytes(trial.EXPECTED_CONF)
        for persistent in (False, True):
            with self.assertRaises(SystemExit):
                trial.rollback(persistent=persistent)
        for path in (self.run_conf, self.etc_conf):
            self.assertEqual(path.read_bytes(), trial.EXPECTED_CONF)
        self.run.assert_not_called()

    def test_explicit_persistent_rollback(self):
        self.etc_conf.write_bytes(trial.EXPECTED_CONF)
        trial.rollback(persistent=True)
        self.assertFalse(self.etc_conf.exists())
        self.assertEqual([call.args[0][1] for call in self.run.call_args_list], ["daemon-reload"])

    def test_unknown_contents(self):
        self.run_conf.write_bytes(b"other settings")
        with self.assertRaises(SystemExit):
            trial.rollback()
        self.assertEqual(self.run_conf.read_bytes(), b"other settings")
        self.run.assert_not_called()

    def test_busy_before_unlink(self):
        self.run_conf.write_bytes(trial.EXPECTED_CONF)
        self.idle.return_value = False
        with self.assertRaises(SystemExit):
            trial.rollback()
        self.assertTrue(self.run_conf.exists())
        self.run.assert_not_called()

    def test_busy_before_restart(self):
        self.run_conf.write_bytes(trial.EXPECTED_CONF)
        self.idle.side_effect = [True, False]
        self.members.return_value = [(122, "candidate")]
        with self.assertRaises(SystemExit):
            trial.rollback()
        self.assertFalse(self.run_conf.exists())
        self.assertEqual([call.args[0][1] for call in self.run.call_args_list], ["daemon-reload"])

    def test_effective_override_prevents_restart(self):
        for props in ("BindReadOnlyPaths=/source:/target\nDropInPaths=\n",
                      "BindReadOnlyPaths=\nDropInPaths=/lib/systemd/system/qidi-client.service.d/90-q2-ota.conf\n"):
            with self.subTest(props=props):
                self.props.return_value = props
                self.run_conf.write_bytes(trial.EXPECTED_CONF)
                self.run.reset_mock()
                with self.assertRaises(SystemExit):
                    trial.rollback()
                self.assertEqual([call.args[0][1] for call in self.run.call_args_list], ["daemon-reload"])
                self.members.assert_not_called()


class HeaterTests(unittest.TestCase):
    def test_available_heaters_and_box(self):
        main = ["extruder", "heater_bed", "heater_generic chamber"]
        box = "heater_generic heater_box1"
        for heaters, target, stable, expected in (
            (main + [box], 0, True, True), (main + [box], 45, True, False),
            (main, 0, True, False), (main + [box], 0, False, False),
        ):
            with self.subTest(heaters=heaters, target=target, stable=stable):
                listing = {"heaters": {"available_heaters": heaters}}
                sample = {
                    "heaters": {"available_heaters": heaters if stable else main},
                    "print_stats": {"state": "standby"}, "virtual_sdcard": {"is_active": False},
                    "idle_timeout": {"state": "Ready"}, "box_extras": {"is_tool_change": 0},
                    "multi_color_controller": {"box_count": 1, "operation": {"operate_state": 0, "box_button_state": 0},
                        "task": {"current_queue": [], "current_step": "", "flow_id": None, "is_paused": False}},
                    **{k: {"target": target if k == box else 0} for k in heaters},
                }
                with patch.object(trial, "query_objects", side_effect=[listing, sample]) as query:
                    self.assertIs(trial.idle(), expected)
                    self.assertTrue(set(heaters).issubset(query.call_args.args[0]))


if __name__ == "__main__":
    unittest.main()
