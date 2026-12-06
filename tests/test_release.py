"""Exercise package entry points without systemd, QIDI hardware or firmware."""
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

with ExitStack() as imports:
    if os.name == "nt":
        imports.enter_context(patch.dict(sys.modules, fcntl=MagicMock()))
    import freedom
    from scripts import patch_q2_ota as generator


class PackageTests(unittest.TestCase):
    def test_all_pinned_sources_and_factory_rejection(self):
        def command(*args):
            return freedom.q.VERSION

        digest = freedom.rollback.digest

        def with_factory_mismatch(path):
            return "wrong" if path == freedom.rollback.ORIGINAL else digest(path)

        with patch.object(freedom.q, "command", side_effect=command):
            with patch.object(freedom.rollback, "digest", side_effect=with_factory_mismatch):
                with self.assertRaisesRegex(RuntimeError, "Unsupported SHA-256"):
                    freedom.fingerprints()

    def test_generator_writes_only_a_verified_new_copy(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "source"
            dest = Path(folder) / "candidate"
            stock = bytes.fromhex("e26d0594") + b"rest"
            patched = generator.NOP + b"rest"
            source.write_bytes(stock)
            values = {"STOCK": hashlib.sha256(stock).hexdigest(),
                      "CANDIDATE": hashlib.sha256(patched).hexdigest(), "SITES": ((0, stock[:4], 0),)}
            with patch.multiple(generator, **values), patch.object(generator, "verify_layout") as layout:
                generator.write_copy(source, dest)
                self.assertEqual(layout.call_count, 2)
                self.assertEqual(source.read_bytes(), stock)
                self.assertEqual(dest.read_bytes(), patched)
                with self.assertRaises(FileExistsError):
                    generator.write_copy(source, dest)
                source.write_bytes(b"unexpected")
                with self.assertRaises(ValueError):
                    generator.write_copy(source, dest)
                self.assertEqual(dest.read_bytes(), patched)

    def test_trial_guards_candidate_before_install(self):
        with tempfile.TemporaryDirectory() as folder, ExitStack() as mocks:
            order = MagicMock()
            for name in ("stock_ready", "stage", "probe", "idle", "installed", "confirm_candidate", "accept_file"):
                mocks.enter_context(patch.object(freedom, name, getattr(order, name)))
            mocks.enter_context(patch.object(freedom.q, "RUNTIME", Path(folder)))
            mocks.enter_context(patch.object(freedom.q, "ensure_dir"))
            mocks.enter_context(patch.object(os, "geteuid", return_value=0, create=True))
            mocks.enter_context(patch.object(freedom.fcntl, "flock"))
            mocks.enter_context(patch.object(sys, "argv", ["freedom.py", "install"]))
            freedom.main()
            self.assertEqual([call[0] for call in order.mock_calls],
                             ["stock_ready", "stage", "probe", "idle", "installed", "confirm_candidate", "accept_file"])
            self.assertEqual(order.installed.call_args.args, ("install",))

    def test_failed_candidate_requests_independent_rollback(self):
        with tempfile.TemporaryDirectory() as folder, ExitStack() as mocks:
            for name in ("stock_ready", "stage", "probe", "idle", "installed"):
                mocks.enter_context(patch.object(freedom, name))
            marker = mocks.enter_context(patch.object(freedom, "accept_file"))
            mocks.enter_context(patch.object(freedom, "confirm_candidate", side_effect=RuntimeError("health")))
            command = mocks.enter_context(patch.object(freedom.q, "command"))
            mocks.enter_context(patch.object(freedom.q, "RUNTIME", Path(folder)))
            mocks.enter_context(patch.object(freedom.q, "ensure_dir"))
            mocks.enter_context(patch.object(os, "geteuid", return_value=0, create=True))
            mocks.enter_context(patch.object(freedom.fcntl, "flock"))
            mocks.enter_context(patch.object(sys, "argv", ["freedom.py", "install"]))
            with self.assertRaisesRegex(RuntimeError, "health"):
                freedom.main()
            command.assert_called_once_with("systemctl", "start", "--no-block", freedom.q.SERVICE)
            marker.assert_not_called()

