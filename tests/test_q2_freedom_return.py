"""Неруйнівні тести точного вилучення drop-in та повторної спроби відкату."""
from contextlib import ExitStack
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

module_path = Path(__file__).resolve().parents[1] / "scripts/freedom_patch/q2_freedom.py"
spec = importlib.util.spec_from_file_location("q2_freedom", module_path)
freedom = importlib.util.module_from_spec(spec)
with ExitStack() as imports:
    if os.name == "nt":
        imports.enter_context(patch.dict(sys.modules, fcntl=MagicMock()))
    spec.loader.exec_module(freedom)


class ReturnTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.drop = root / "90-q2-ota.conf"
        self.pending = root / "return-pending"
        self.drop.write_bytes(b"binding")
        self.rollback = MagicMock()
        self.h = {"PERSISTENT_DROPIN": self.drop, "RUNTIME_DROPIN": root / "runtime.conf",
                  "ORIGINAL": root / "stock", "ORIGINAL_SHA": "stock", "EXPECTED_CONF": b"binding",
                  "digest": lambda p: freedom.CORE_SHA if p == freedom.CORE else "stock",
                  "members": lambda: [(42, "stock")], "LOCK_DIR": root, "rollback": self.rollback}
        for name in ("secure", "sync_dir", "unit_state", "paths_match", "command", "ensure_dir"):
            stack.enter_context(patch.object(freedom, name))
        stack.enter_context(patch.object(freedom, "PENDING", self.pending))
        stack.enter_context(patch.object(freedom, "publish", lambda p, data, mode: p.write_bytes(data)))

    def test_unavailable_idle_probe_preserves_retry(self):
        self.rollback.side_effect = [RuntimeError("Moonraker"), None]
        with self.assertRaisesRegex(RuntimeError, "Moonraker"):
            freedom.restore(self.h, False)
        self.assertFalse(self.drop.exists())
        self.assertTrue(self.pending.exists())
        freedom.restore(self.h, False)
        self.assertFalse(self.pending.exists())
        self.assertEqual(self.rollback.call_count, 2)

    def test_unknown_dropin_is_preserved(self):
        self.drop.write_bytes(b"different")
        with self.assertRaisesRegex(RuntimeError, "drop-in"):
            freedom.restore(self.h, False)
        self.assertEqual(self.drop.read_bytes(), b"different")
        self.rollback.assert_not_called()

    def test_incompatible_factory_stops_before_removal(self):
        self.h["ORIGINAL_SHA"] = "other"
        with self.assertRaises(RuntimeError):
            freedom.restore(self.h, False)
        self.assertTrue(self.drop.exists())
        self.rollback.assert_not_called()

