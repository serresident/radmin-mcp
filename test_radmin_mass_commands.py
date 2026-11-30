import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from radmin_mass_commands import MassCommandRun, Status, Target, show_mass_command_dialog, write_report


class FakeEngine:
    def __init__(self, host, port, timeout, log, outcome=None, gate=None):
        self.host = host
        self.log = log
        self.outcome = outcome
        self.gate = gate
        self.log.append((host, "init", port, timeout))

    def connect(self, username, password):
        self.log.append((self.host, "connect"))
        if self.outcome == "connect_timeout":
            raise TimeoutError("sensitive exception")
        if self.outcome == "connect_error":
            raise ValueError("sensitive exception")
        return True

    def execute_with_status(self, command, timeout):
        self.log.append((self.host, "execute", command, timeout))
        if self.gate:
            self.gate.wait(5)
        if self.outcome == "timeout":
            raise TimeoutError("sensitive exception")
        if self.outcome == "error":
            raise ValueError("sensitive exception")
        return "sensitive password in remote output", None if self.outcome == "shadow" else 2 if self.outcome == "nonzero" else 0

    def close(self):
        self.log.append((self.host, "close"))


class MassCommandTests(unittest.TestCase):
    def setUp(self):
        self.targets = (Target("pc1"), Target("pc2", 5000))
        self.log = []

    def factory(self, host, port, timeout):
        return FakeEngine(host, port, timeout, self.log)

    def provider(self, target):
        return "user", "sensitive password"

    def run_for(self, **kwargs):
        return MassCommandRun(self.targets, "echo ready", self.provider,
                              engine_factory=self.factory, **kwargs)

    def test_confirmation_is_exact_one_shot_and_no_network_on_refusal(self):
        run = self.run_for()
        seen = []
        self.assertFalse(run.start(lambda command, targets: seen.append((command, targets)) or False))
        self.assertEqual(seen, [("echo ready", self.targets)])
        self.assertEqual(self.log, [])
        self.assertTrue(run.wait(0))
        self.assertEqual([r.status for r in run.snapshot()], [Status.CANCELLED] * 2)
        with self.assertRaises(RuntimeError):
            run.start(lambda *_: True)

    def test_only_literal_true_is_confirmation(self):
        run = self.run_for()
        self.assertFalse(run.start(lambda *_: 1))
        self.assertEqual(self.log, [])

    def test_success_and_report_are_secret_free(self):
        run = self.run_for(connect_timeout=3, command_timeout=7)
        self.assertTrue(run.start(lambda *_: True))
        self.assertTrue(run.wait(5))
        report = run.snapshot()
        self.assertEqual([r.status for r in report], [Status.COMPLETED] * 2)
        self.assertEqual([r.exit_code for r in report], [0, 0])
        self.assertNotIn("sensitive", repr(report))
        self.assertNotIn("echo ready", repr(report))
        self.assertEqual(len([x for x in self.log if x[1] == "execute"]), 2)
        self.assertTrue(all(x[-1] == 7 for x in self.log if x[1] == "execute"))
        self.assertTrue(all(x[-1] == 3 for x in self.log if x[1] == "init"))
        self.assertEqual(len([x for x in self.log if x[1] == "close"]), 2)

    def test_failures_are_classified_without_retry_or_exception_text(self):
        outcomes = {"pc1": "timeout", "pc2": "connect_timeout", "pc3": "error", "pc4": "connect_error"}
        targets = tuple(Target(host) for host in outcomes) + (Target("pc5"),)

        def factory(host, port, timeout):
            return FakeEngine(host, port, timeout, self.log, outcomes[host])

        def provider(target):
            if target.host == "pc5":
                raise ValueError("sensitive password")
            return self.provider(target)

        run = MassCommandRun(targets, "command", provider, engine_factory=factory)
        run.start(lambda *_: True)
        self.assertTrue(run.wait(5))
        report = run.snapshot()
        self.assertEqual([r.status for r in report], [Status.EXECUTION_TIMEOUT, Status.CONNECTION_TIMEOUT,
                         Status.EXECUTION_ERROR, Status.CONNECTION_ERROR, Status.CREDENTIALS_ERROR])
        self.assertNotIn("sensitive", repr(report))
        self.assertEqual(len([x for x in self.log if x[1] == "init"]), 4)
        self.assertEqual(len([x for x in self.log if x[1] == "execute"]), 2)
        self.assertEqual(len([x for x in self.log if x[1] == "close"]), 4)

    def test_bounded_concurrency_and_cancel_pending(self):
        gate = threading.Event()
        targets = tuple(Target(f"pc{i}") for i in range(8))

        def factory(host, port, timeout):
            return FakeEngine(host, port, timeout, self.log, gate=gate)

        run = MassCommandRun(targets, "command", self.provider, max_workers=2, engine_factory=factory)
        self.addCleanup(gate.set)
        run.start(lambda *_: True)
        deadline = time.monotonic() + 5
        while len([x for x in self.log if x[1] == "execute"]) < 2 and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertEqual(len([x for x in self.log if x[1] == "execute"]), 2)
        run.cancel()
        gate.set()
        self.assertTrue(run.wait(5))
        statuses = [r.status for r in run.snapshot()]
        self.assertEqual(statuses.count(Status.COMPLETED), 2)
        self.assertEqual(statuses.count(Status.CANCELLED), 6)
        self.assertEqual(len([x for x in self.log if x[1] == "execute"]), 2)

    def test_nonzero_exit_is_reported(self):
        def factory(host, port, timeout):
            return FakeEngine(host, port, timeout, self.log, "nonzero")
        run = MassCommandRun(self.targets, "command", self.provider, engine_factory=factory)
        run.start(lambda *_: True)
        self.assertTrue(run.wait(5))
        self.assertTrue(all(r.status == Status.NONZERO_EXIT and r.exit_code == 2 for r in run.snapshot()))

    def test_nonzero_without_exact_exit_code_is_not_success(self):
        def factory(host, port, timeout):
            return FakeEngine(host, port, timeout, self.log, "shadow")
        run = MassCommandRun(self.targets, "command", self.provider, engine_factory=factory)
        run.start(lambda *_: True)
        self.assertTrue(run.wait(5))
        self.assertTrue(all(r.status == Status.NONZERO_EXIT and r.exit_code is None for r in run.snapshot()))

    def test_partial_worker_start_failure_never_executes(self):
        run = self.run_for(max_workers=2)
        original = threading.Thread.start
        calls = []
        def start(thread):
            calls.append(thread)
            if len(calls) == 2:
                raise RuntimeError("thread start failed")
            return original(thread)
        with patch.object(threading.Thread, "start", autospec=True, side_effect=start):
            with self.assertRaises(RuntimeError):
                run.start(lambda *_: True)
        self.assertTrue(run.wait(5))
        self.assertEqual(self.log, [])

    def test_report_export_contains_only_results(self):
        run = self.run_for()
        run.start(lambda *_: True)
        self.assertTrue(run.wait(5))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.csv"
            write_report(path, run.snapshot())
            text = path.read_text(encoding="utf-8-sig")
        self.assertIn("pc1;4899;completed;0", text)
        self.assertNotIn("sensitive", text)
        self.assertNotIn("echo ready", text)

    def test_cancel_during_confirmation_prevents_start(self):
        run = self.run_for()
        def confirm(*_):
            run.cancel()
            return True
        self.assertFalse(run.start(confirm))
        self.assertTrue(run.wait(0))
        self.assertFalse(self.log)

    def test_invalid_inputs(self):
        for host in ("", "pc /shutdown", "pc:123", "a\nb", "999.1.1.1"):
            with self.subTest(host=host), self.assertRaises(ValueError):
                Target(host)
        for port in (True, 0, 65536, "4899"):
            with self.subTest(port=port), self.assertRaises(ValueError):
                Target("pc", port)
        for command in ("", "  ", "a\nb", "a\rb", "a\x1b", "echo \u20ac"):
            with self.subTest(command=command), self.assertRaises(ValueError):
                MassCommandRun(self.targets, command, self.provider)
        for options in ({"max_workers": 0}, {"max_workers": 33}, {"command_timeout": float("nan")},
                        {"connect_timeout": 0}, {"connect_timeout": 301}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.run_for(**options)
        with self.assertRaises(ValueError):
            MassCommandRun([Target("pc"), Target("PC.")], "command", self.provider)
        with self.assertRaises(ValueError):
            MassCommandRun([Target("::1"), Target("0:0:0:0:0:0:0:1")], "command", self.provider)

    def test_confirmation_exception_cancels_and_completes(self):
        run = self.run_for()
        def confirm(*_):
            raise RuntimeError("confirmation failed")
        with self.assertRaises(RuntimeError):
            run.start(confirm)
        self.assertTrue(run.wait(0))
        self.assertEqual([r.status for r in run.snapshot()], [Status.CANCELLED] * 2)
        self.assertFalse(self.log)


class DialogTests(unittest.TestCase):
    def test_confirmation_dialog_displays_exact_command_and_all_targets(self):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        try:
            from PyQt6.QtCore import QTimer
            from PyQt6.QtWidgets import QApplication, QDialog, QLineEdit, QPlainTextEdit, QPushButton
        except ImportError:
            self.skipTest("PyQt6 unavailable")
        app = QApplication.instance() or QApplication([])
        seen = []
        targets = (Target("pc1"), Target("pc2", 5000))

        def inspect_confirmation():
            dialog = app.activeModalWidget()
            seen.append(dialog.findChild(QPlainTextEdit).toPlainText())
            dialog.reject()
            QTimer.singleShot(0, app.activeModalWidget().reject)

        def open_confirmation():
            dialog = app.activeModalWidget()
            dialog.findChild(QLineEdit).setText("echo exact")
            QTimer.singleShot(0, inspect_confirmation)
            next(b for b in dialog.findChildren(QPushButton) if b.text() == "Проверить и запустить").click()

        QTimer.singleShot(0, open_confirmation)
        with patch("socket.create_connection", side_effect=AssertionError("network forbidden")):
            show_mass_command_dialog(None, targets, lambda _: ("user", "password"),
                                     engine_factory=lambda *a, **k: self.fail("engine started"))
        self.assertEqual(seen, ["КОМАНДА:\necho exact\n\nЦЕЛИ:\npc1:4899\npc2:5000"])


if __name__ == "__main__":
    unittest.main()
