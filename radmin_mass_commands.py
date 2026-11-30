"""Isolated mass-command dialog and controller; no credentials or output in reports.

Integration: call show_mass_command_dialog(parent, targets, credentials_provider).
The provider receives a Target on a worker thread and returns (username, password).
See the public classes below for non-GUI use. Nothing runs on import.
"""

from dataclasses import dataclass
from enum import Enum
import csv
import ipaddress
import math
import re
import threading


@dataclass(frozen=True)
class Target:
    host: str
    port: int = 4899

    def __post_init__(self):
        if not isinstance(self.host, str) or not self.host or self.host != self.host.strip():
            raise ValueError("Invalid host")
        try:
            ipaddress.ip_address(self.host)
        except ValueError:
            host = self.host.rstrip(".")
            labels = host.split(".")
            if (not host or len(host) > 253 or any(
                not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
                for label in labels
            )):
                raise ValueError("Invalid host") from None
            if all(c in "0123456789." for c in host):
                raise ValueError("Invalid IP address") from None
        if isinstance(self.port, bool) or not isinstance(self.port, int) or not 1 <= self.port <= 65535:
            raise ValueError("Invalid port")

    def __str__(self):
        return f"[{self.host}]:{self.port}" if ":" in self.host else f"{self.host}:{self.port}"

    def identity(self):
        try:
            host = ipaddress.ip_address(self.host).compressed
        except ValueError:
            host = self.host.casefold().rstrip(".")
        return host, self.port


class Status(str, Enum):
    PENDING = "pending"
    CONNECTING = "connecting"
    EXECUTING = "executing"
    COMPLETED = "completed"
    NONZERO_EXIT = "nonzero_exit"
    CONNECTION_TIMEOUT = "connection_timeout"
    EXECUTION_TIMEOUT = "execution_timeout_unknown"
    CONNECTION_ERROR = "connection_error"
    EXECUTION_ERROR = "execution_error_unknown"
    CREDENTIALS_ERROR = "credentials_error"
    CANCELLED = "cancelled"


@dataclass(frozen=True)
class HostReport:
    target: Target
    status: Status
    exit_code: int | None = None


def write_report(path, reports):
    """Export host results only, without commands, credentials or remote output."""
    with open(path, "w", encoding="utf-8-sig", newline="") as output:
        writer = csv.writer(output, delimiter=";")
        writer.writerow(("host", "port", "status", "exit_code"))
        for report in reports:
            writer.writerow((report.target.host, report.target.port, report.status.value,
                             "" if report.exit_code is None else report.exit_code))


def _default_engine(host, port, timeout):
    from radmin_telnet_engine import RadminTelnetEngine
    return RadminTelnetEngine(host, port, timeout=timeout)


class MassCommandRun:
    """One-shot run. confirm(command, targets) must explicitly return True.

    The provider is called on worker threads; it must be thread-safe and must not
    show GUI dialogs. start() is non-blocking after confirmation; snapshot(),
    cancel(), and wait(timeout) are thread-safe. No retries are ever performed.
    Returned reports contain only targets and statuses, never command/output/errors.
    """

    def __init__(self, targets, command, credentials_provider, *, max_workers=4,
                 connect_timeout=10.0, command_timeout=15.0, engine_factory=None):
        self._targets = tuple(targets)
        if not self._targets or any(not isinstance(t, Target) for t in self._targets):
            raise ValueError("At least one valid Target is required")
        if len({t.identity() for t in self._targets}) != len(self._targets):
            raise ValueError("Duplicate target")
        if (not isinstance(command, str) or not command.strip() or
                any(ord(c) < 32 or ord(c) == 127 for c in command)):
            raise ValueError("Command must be a nonempty single line without control characters")
        try:
            command.encode("cp866")
        except UnicodeEncodeError:
            raise ValueError("Command must be representable in CP866") from None
        if not callable(credentials_provider):
            raise ValueError("Credentials provider must be callable")
        if isinstance(max_workers, bool) or not isinstance(max_workers, int) or not 1 <= max_workers <= 32:
            raise ValueError("max_workers must be between 1 and 32")
        for timeout in (connect_timeout, command_timeout):
            if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or not 0 < timeout <= 300:
                raise ValueError("Timeouts must be between 0 and 300 seconds")
        if connect_timeout > 30:
            raise ValueError("Connection timeout must not exceed 30 seconds")
        self._command = command
        self._provider = credentials_provider
        self._factory = engine_factory or _default_engine
        self._workers = min(max_workers, len(self._targets))
        self._connect_timeout = connect_timeout
        self._command_timeout = command_timeout
        self._statuses = [Status.PENDING] * len(self._targets)
        self._exit_codes = [None] * len(self._targets)
        self._lock = threading.Lock()
        self._done = threading.Event()
        self._start_gate = threading.Event()
        self._started = False
        self._cancelled = False
        self._next = 0
        self._remaining = 0

    def start(self, confirm):
        """Invoke confirm once with exact immutable targets and command; False cancels."""
        if not callable(confirm):
            raise ValueError("A confirmation callback is required")
        with self._lock:
            if self._started:
                raise RuntimeError("Run is one-shot")
            self._started = True
        try:
            approved = confirm(self._command, self._targets) is True
        except BaseException:
            self.cancel()
            self._command = None
            self._provider = None
            self._done.set()
            raise
        with self._lock:
            if not approved or self._cancelled:
                self._cancelled = True
                self._statuses = [Status.CANCELLED] * len(self._targets)
                self._command = None
                self._provider = None
                self._done.set()
                return False
            self._remaining = self._workers
        started = 0
        try:
            for _ in range(self._workers):
                threading.Thread(target=self._worker, daemon=True).start()
                started += 1
        except BaseException:
            self.cancel()
            with self._lock:
                self._remaining = started
                if not started:
                    self._command = None
                    self._provider = None
                    self._done.set()
            self._start_gate.set()
            raise
        self._start_gate.set()
        return True

    def cancel(self):
        """Stop scheduling new targets; already started targets are not interrupted."""
        with self._lock:
            self._cancelled = True
            for index, status in enumerate(self._statuses):
                if status == Status.PENDING:
                    self._statuses[index] = Status.CANCELLED

    def snapshot(self):
        with self._lock:
            return tuple(HostReport(target, status, code) for target, status, code in
                         zip(self._targets, self._statuses, self._exit_codes))

    def wait(self, timeout=None):
        return self._done.wait(timeout)

    def _set_status(self, index, status):
        with self._lock:
            self._statuses[index] = status

    def _worker(self):
        try:
            self._start_gate.wait()
            while True:
                with self._lock:
                    if self._cancelled or self._next >= len(self._targets):
                        return
                    index = self._next
                    self._next += 1
                    self._statuses[index] = Status.CONNECTING
                self._execute_target(index)
        finally:
            with self._lock:
                self._remaining -= 1
                if self._remaining == 0:
                    self._command = None
                    self._provider = None
                    self._done.set()

    def _execute_target(self, index):
        target = self._targets[index]
        engine = None
        try:
            try:
                username, password = self._provider(target)
                if not isinstance(username, str) or not isinstance(password, str):
                    raise ValueError("Invalid credentials")
            except Exception:
                self._set_status(index, Status.CREDENTIALS_ERROR)
                return
            try:
                engine = self._factory(target.host, target.port, timeout=self._connect_timeout)
                if engine.connect(username=username, password=password) is not True:
                    raise RuntimeError("Connection failed")
            except TimeoutError:
                self._set_status(index, Status.CONNECTION_TIMEOUT)
                return
            except Exception:
                self._set_status(index, Status.CONNECTION_ERROR)
                return
            finally:
                username = password = None
            self._set_status(index, Status.EXECUTING)
            try:
                _output, exit_code = engine.execute_with_status(self._command, timeout=self._command_timeout)
                if exit_code is not None and (isinstance(exit_code, bool) or not isinstance(exit_code, int)):
                    raise ValueError("Invalid exit code")
            except TimeoutError:
                self._set_status(index, Status.EXECUTION_TIMEOUT)
            except Exception:
                self._set_status(index, Status.EXECUTION_ERROR)
            else:
                with self._lock:
                    self._exit_codes[index] = exit_code
                    self._statuses[index] = Status.COMPLETED if exit_code == 0 else Status.NONZERO_EXIT
        finally:
            if engine is not None:
                try:
                    engine.close()
                except Exception:
                    pass


def show_mass_command_dialog(parent, targets, credentials_provider, *, max_workers=4,
                             connect_timeout=10.0, command_timeout=15.0, engine_factory=None):
    """Open modal PyQt6 dialog. targets is an iterable of Target; returns its dialog result.

    Call from the Qt GUI thread. The credentials provider runs in worker threads.
    Closing the dialog cancels only pending targets; active operations continue.
    """
    from PyQt6.QtCore import QTimer
    from PyQt6.QtWidgets import (QDialog, QDialogButtonBox, QFileDialog, QFormLayout, QHBoxLayout,
                                 QLabel, QLineEdit, QMessageBox, QPlainTextEdit,
                                 QPushButton, QVBoxLayout)

    targets = tuple(targets)
    labels = {
        Status.PENDING: "Ожидает",
        Status.CONNECTING: "Подключение",
        Status.EXECUTING: "Выполнение",
        Status.COMPLETED: "Завершено, код 0",
        Status.NONZERO_EXIT: "Завершено с ненулевым кодом (точное значение не определено)",
        Status.CONNECTION_TIMEOUT: "Тайм-аут подключения",
        Status.EXECUTION_TIMEOUT: "Тайм-аут, исход неизвестен",
        Status.CONNECTION_ERROR: "Ошибка подключения",
        Status.EXECUTION_ERROR: "Ошибка, исход неизвестен",
        Status.CREDENTIALS_ERROR: "Ошибка получения учётных данных",
        Status.CANCELLED: "Отменено до запуска",
    }

    class Dialog(QDialog):
        def __init__(self):
            super().__init__(parent)
            self.setWindowTitle("Массовая команда")
            self.resize(700, 500)
            self.run = None
            layout = QVBoxLayout(self)
            form = QFormLayout()
            self.command = QLineEdit()
            form.addRow("Команда:", self.command)
            layout.addLayout(form)
            layout.addWidget(QLabel("Цели и статусы. Вывод команды не сохраняется."))
            layout.addWidget(QLabel("Отмена не прерывает уже запущенные задачи; их исход может быть неизвестен."))
            self.report = QPlainTextEdit()
            self.report.setReadOnly(True)
            layout.addWidget(self.report)
            buttons = QHBoxLayout()
            self.start_button = QPushButton("Проверить и запустить")
            self.cancel_button = QPushButton("Отменить ожидающие")
            self.save_button = QPushButton("Сохранить отчёт CSV")
            self.close_button = QPushButton("Закрыть")
            for button in (self.start_button, self.cancel_button, self.save_button, self.close_button):
                buttons.addWidget(button)
            layout.addLayout(buttons)
            self.start_button.clicked.connect(self.start_run)
            self.cancel_button.clicked.connect(self.cancel_run)
            self.save_button.clicked.connect(self.save_report)
            self.close_button.clicked.connect(self.reject)
            self.timer = QTimer(self)
            self.timer.timeout.connect(self.refresh)
            self.refresh()

        def confirm(self, command, selected):
            dialog = QDialog(self)
            dialog.setWindowTitle("Подтверждение команды и всех целей")
            dialog.resize(700, 500)
            layout = QVBoxLayout(dialog)
            layout.addWidget(QLabel("Проверьте точный текст команды и все цели перед запуском:"))
            text = QPlainTextEdit()
            text.setReadOnly(True)
            text.setPlainText("КОМАНДА:\n" + command + "\n\nЦЕЛИ:\n" + "\n".join(map(str, selected)))
            layout.addWidget(text)
            buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
            buttons.button(QDialogButtonBox.StandardButton.Ok).setText("Выполнить на всех целях")
            buttons.button(QDialogButtonBox.StandardButton.Cancel).setFocus()
            buttons.accepted.connect(dialog.accept)
            buttons.rejected.connect(dialog.reject)
            layout.addWidget(buttons)
            return dialog.exec() == QDialog.DialogCode.Accepted

        def start_run(self):
            try:
                run = MassCommandRun(targets, self.command.text(), credentials_provider,
                                     max_workers=max_workers, connect_timeout=connect_timeout,
                                     command_timeout=command_timeout, engine_factory=engine_factory)
                if not run.start(self.confirm):
                    return
            except Exception:
                QMessageBox.warning(self, "Запуск невозможен", "Проверьте команду, цели и параметры. Команда должна быть однострочной и кодироваться в CP866.")
                return
            self.run = run
            self.command.clear()
            self.command.setEnabled(False)
            self.start_button.setEnabled(False)
            self.timer.start(100)
            self.refresh()

        def cancel_run(self):
            if self.run:
                self.run.cancel()
                self.refresh()

        def save_report(self):
            path, _ = QFileDialog.getSaveFileName(self, "Сохранить отчёт", "radmin_report.csv", "CSV (*.csv)")
            if not path:
                return
            reports = self.run.snapshot() if self.run else tuple(HostReport(t, Status.PENDING) for t in targets)
            try:
                write_report(path, reports)
            except OSError as exc:
                QMessageBox.critical(self, "Ошибка сохранения отчёта", str(exc))

        def refresh(self):
            reports = self.run.snapshot() if self.run else tuple(HostReport(t, Status.PENDING) for t in targets)
            self.report.setPlainText("\n".join(
                f"{r.target}  {labels[r.status]}" + (f" ({r.exit_code})" if r.status == Status.NONZERO_EXIT else "")
                for r in reports
            ))
            if self.run and self.run.wait(0):
                self.timer.stop()

        def done(self, result):
            if self.run and not self.run.wait(0):
                self.cancel_run()
                QMessageBox.information(self, "Ожидание", "Ожидающие задачи отменены. Дождитесь завершения уже начатых операций, чтобы увидеть отчёт.")
                return
            super().done(result)

    return Dialog().exec()
