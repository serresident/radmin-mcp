import sys
import csv
import struct
import math
import tempfile
import subprocess
import os
import json
import threading
import time
import re
import ctypes
import socket
import ctypes.wintypes as wt
from PyQt6.QtWidgets import (QApplication, QMainWindow, QTreeWidget, QTreeWidgetItem,
                             QVBoxLayout, QHBoxLayout, QWidget, QPushButton, QFileDialog,
                             QMessageBox, QAbstractItemView, QMenu, QTextEdit, QInputDialog, QLineEdit, QProgressBar,
                             QStyledItemDelegate)
from PyQt6.QtCore import Qt, QThread, pyqtSignal
from PyQt6.QtGui import QColor, QBrush
from radmin_secure_credentials import CredentialStore
from radmin_mass_commands import Target, show_mass_command_dialog

user32 = ctypes.WinDLL("user32", use_last_error=True)
WM_SETTEXT = 0x000C
WM_KEYDOWN = 0x0100
VK_RETURN = 0x0D

EnumChildProc = ctypes.WINFUNCTYPE(
    wt.BOOL,
    wt.HWND,
    wt.LPARAM
)

user32.EnumChildWindows.argtypes = [wt.HWND, EnumChildProc, wt.LPARAM]
user32.GetWindowTextW.argtypes = [wt.HWND, wt.LPWSTR, ctypes.c_int]
user32.GetWindowTextW.restype = ctypes.c_int
user32.GetForegroundWindow.argtypes = []
user32.GetForegroundWindow.restype = wt.HWND
user32.GetWindowThreadProcessId.argtypes = [wt.HWND, ctypes.POINTER(wt.DWORD)]
user32.GetWindowThreadProcessId.restype = wt.DWORD
user32.SendMessageW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, ctypes.c_void_p]
user32.PostMessageW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]

RADMIN_RE = re.compile(r"(Radmin).*[:：]\s*(.+)", re.IGNORECASE)
WINDOWS_RE = re.compile(r"(Windows).*[:：]\s*(.+)", re.IGNORECASE)

class RadminAutoFill:
    def __init__(self):
        self.radmin_re = RADMIN_RE
        self.windows_re = WINDOWS_RE

    def is_login_window(self, title):
        return bool(self.radmin_re.search(title) or self.windows_re.search(title))

    def get_window_text(self, hwnd):
        buf = ctypes.create_unicode_buffer(256)
        user32.GetWindowTextW(hwnd, buf, len(buf))
        return buf.value

    def get_login_type(self, title):
        if self.radmin_re.search(title):
            return "radmin"
        if self.windows_re.search(title):
            return "windows"
        return None

    def find_login_controls(self, hwnd):
        title = self.get_window_text(hwnd)
        login_type = self.get_login_type(title)
        if login_type is None:
            return None

        controls = {
            "username": None,
            "password": None,
            "domain": None,
            "ok": None,
            "cancel": None,
            "checkbox": None,
        }
        state = {"tab": 0}

        @EnumChildProc
        def callback(child, lParam):
            idx = state["tab"]

            if login_type == "radmin":
                if idx == 0:
                    controls["username"] = child
                elif idx == 2:
                    controls["password"] = child
                elif idx == 4:
                    controls["checkbox"] = child
                elif idx == 5:
                    controls["ok"] = child
                elif idx == 6:
                    controls["cancel"] = child
            else:  # windows
                if idx == 0:
                    controls["username"] = child
                elif idx == 2:
                    controls["password"] = child
                elif idx == 4:
                    controls["domain"] = child
                elif idx == 6:
                    controls["checkbox"] = child
                elif idx == 7:
                    controls["ok"] = child
                elif idx == 8:
                    controls["cancel"] = child

            state["tab"] += 1
            return True

        user32.EnumChildWindows(hwnd, callback, 0)
        controls["login_type"] = login_type
        controls["title"] = title
        return controls

    def fill_credentials(self, controls, username, password, domain=None, auto_enter=False):
        if controls["username"]:
            buf = ctypes.create_unicode_buffer(username)
            user32.SendMessageW(controls["username"], WM_SETTEXT, 0, ctypes.cast(buf, ctypes.c_void_p))
        if controls["password"]:
            buf = ctypes.create_unicode_buffer(password)
            user32.SendMessageW(controls["password"], WM_SETTEXT, 0, ctypes.cast(buf, ctypes.c_void_p))
        if domain and controls["domain"]:
            buf = ctypes.create_unicode_buffer(domain)
            user32.SendMessageW(controls["domain"], WM_SETTEXT, 0, ctypes.cast(buf, ctypes.c_void_p))
        if auto_enter and controls["ok"]:
            user32.PostMessageW(controls["ok"], WM_KEYDOWN, VK_RETURN, 0)

    def try_autofill_foreground(self, username, password, domain=None, auto_enter=False, process_id=None):
        hwnd = user32.GetForegroundWindow()
        if not hwnd:
            return False
        owner = wt.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
        if process_id is None or owner.value != process_id:
            return False
        title = self.get_window_text(hwnd)
        if not self.is_login_window(title):
            return False

        controls = self.find_login_controls(hwnd)
        if not controls:
            return False

        self.fill_credentials(controls, username, password, domain, auto_enter)
        return True

# --- ПОТОК ДЛЯ ПРОВЕРКИ ДОСТУПНОСТИ (PING / PORT CHECK) ---
class PortCheckerWorker(QThread):
    progress_updated = pyqtSignal(int)
    status_updated = pyqtSignal(object, bool) # Передает элемент дерева и статус (True/False)
    finished = pyqtSignal()

    def __init__(self, hosts):
        super().__init__()
        self.hosts = hosts # Список кортежей: (QTreeWidgetItem, ip, port)

    def run(self):
        total = len(self.hosts)
        for i, (item, ip, port) in enumerate(self.hosts):
            is_online = False
            if ip and ip.strip():
                try:
                    # Пингуем именно порт Radmin (по умолчанию 4899), а не ICMP
                    # Это быстрее и точнее говорит, запущен ли сервер
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                        s.settimeout(0.4) # Таймаут 400мс
                        s.connect((ip, int(port)))
                        is_online = True
                except Exception:
                    pass
            self.status_updated.emit(item, is_online)
            self.progress_updated.emit(i + 1)
        self.finished.emit()

class PasswordDelegate(QStyledItemDelegate):
    def createEditor(self, parent, option, index):
        if index.column() == 4:
            return None
        return super().createEditor(parent, option, index)


class RadminUltimateEditor(QMainWindow):
    log_message = pyqtSignal(str)

    def __init__(self):
        super().__init__()
        self.setWindowTitle("Radmin Book Manager (RPB Editor)")
        self.resize(900, 600)

        # Путь к Radmin (поменяйте, если он установлен в другое место)
        self.radmin_path = r"C:\Program Files (x86)\Radmin Viewer 3\Radmin.exe"
        self.credentials_path = os.path.join(os.path.dirname(__file__), "radmin_credentials.json")
        self.credential_store = CredentialStore()
        self.autofill = RadminAutoFill()
        self.log_message.connect(self.log)

        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        layout = QVBoxLayout(central_widget)

        # --- ПАНЕЛЬ ФАЙЛОВ ---
        file_layout = QHBoxLayout()
        self.btn_open_rpb = QPushButton("📂 Открыть .rpb")
        self.btn_open_rpb.clicked.connect(self.load_rpb)

        self.btn_save_rpb = QPushButton("💾 Сохранить .rpb")
        self.btn_save_rpb.setStyleSheet("background-color: #4CAF50; color: white; font-weight: bold;")
        self.btn_save_rpb.clicked.connect(self.save_rpb_dialog)

        self.btn_import_csv = QPushButton("📥 Импорт CSV")
        self.btn_import_csv.clicked.connect(self.load_csv)

        self.btn_export_csv = QPushButton("📤 Экспорт CSV")
        self.btn_export_csv.clicked.connect(self.save_csv)
        self.btn_import_passwords = QPushButton("Импорт паролей JSON")
        self.btn_import_passwords.clicked.connect(self.import_legacy_credentials)

        file_layout.addWidget(self.btn_open_rpb)
        file_layout.addWidget(self.btn_save_rpb)
        file_layout.addWidget(self.btn_import_csv)
        file_layout.addWidget(self.btn_export_csv)
        file_layout.addWidget(self.btn_import_passwords)
        layout.addLayout(file_layout)

        # --- ПАНЕЛЬ ПОИСКА ---
        self.search_bar = QLineEdit()
        self.search_bar.setPlaceholderText("🔍 Быстрый поиск по имени, IP или логину...")
        self.search_bar.setStyleSheet("font-size: 13px; padding: 4px;")
        self.search_bar.textChanged.connect(self.filter_tree)
        layout.addWidget(self.search_bar)

        # --- ДЕРЕВО ЗАПИСЕЙ ---
        self.tree = QTreeWidget()
        self.tree.setColumnCount(9)
        self.tree.setHeaderLabels(["Имя записи", "IP / Адрес", "Порт", "Логин", "Пароль", "Домен", "ТипАвторизации", "Тип", "Статус"])
        self.tree.setColumnWidth(0, 250)
        self.tree.setColumnWidth(1, 150)
        self.tree.setColumnWidth(3, 120)
        self.tree.setColumnWidth(4, 120)
        self.tree.setColumnWidth(5, 150)
        self.tree.setColumnWidth(6, 120)
        self.tree.setColumnWidth(8, 80)
        self.tree.setDragEnabled(True)
        self.tree.setAcceptDrops(True)
        self.tree.setDropIndicatorShown(True)
        self.tree.setDragDropMode(QAbstractItemView.DragDropMode.InternalMove)
        self.tree.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.tree.setItemDelegate(PasswordDelegate(self.tree))
        self.tree.itemDoubleClicked.connect(self.on_item_double_clicked)

        # Контекстное меню
        self.tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self.open_context_menu)
        self.tree.itemChanged.connect(self.on_item_changed)

        layout.addWidget(self.tree)

        self.log_area = QTextEdit()
        self.log_area.setReadOnly(True)
        self.log_area.setStyleSheet("font-family: Consolas, monospace; background-color: #1e1e1e; color: #d4d4d4;")
        self.log_area.setFixedHeight(120)
        layout.addWidget(self.log_area)

        # --- ПАНЕЛЬ РЕДАКТИРОВАНИЯ ---
        edit_layout = QHBoxLayout()
        self.btn_add_folder = QPushButton("📁 Добавить папку")
        self.btn_add_folder.clicked.connect(lambda: self.add_item(True))

        self.btn_add_host = QPushButton("💻 Добавить хост")
        self.btn_add_host.clicked.connect(lambda: self.add_item(False))

        self.btn_delete = QPushButton("❌ Удалить")
        self.btn_delete.clicked.connect(self.delete_item)

        self.btn_ping = QPushButton("⚡ Проверить доступность")
        self.btn_ping.clicked.connect(self.start_ping)

        self.btn_mass = QPushButton("Массовая команда")
        self.btn_mass.clicked.connect(self.open_mass_commands)

        self.progress_bar = QProgressBar()
        self.progress_bar.setVisible(False)

        edit_layout.addWidget(self.btn_add_folder)
        edit_layout.addWidget(self.btn_add_host)
        edit_layout.addWidget(self.btn_delete)
        edit_layout.addWidget(self.btn_ping)
        edit_layout.addWidget(self.btn_mass)
        layout.addLayout(edit_layout)
        layout.addWidget(self.progress_bar)

    # --- ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ ---
    def read_utf16(self, data, offset, max_size):
        raw_bytes = data[offset:offset+max_size]
        try: return raw_bytes.decode('utf-16le').split('\x00')[0]
        except: return ""

    def write_utf16(self, buffer, offset, text):
        b_text = text.encode('utf-16le')
        if len(b_text) > 198:
            raise ValueError("Поле RPB превышает 99 символов UTF-16; запись отменена")
        buffer[offset:offset+len(b_text)] = b_text

    def read_utf16_any(self, data, offsets, max_size):
        for offset in offsets:
            value = self.read_utf16(data, offset, max_size)
            if value:
                return value
        return ""

    def get_host_credential(self, item):
        if not item.text(1).strip():
            return None
        credential = self.credential_store.get(item.text(1), item.text(2) or "4899")
        if credential and credential.username and item.text(3) and credential.username.casefold() != item.text(3).casefold():
            return None
        return credential

    def refresh_password_indicator(self, item):
        try:
            present = self.get_host_credential(item) is not None
        except (ValueError, TypeError):
            present = False
        self.tree.blockSignals(True)
        try:
            item.setText(4, "Установлен" if present else "")
        finally:
            self.tree.blockSignals(False)

    def on_item_double_clicked(self, item, column):
        if column == 4 and item.text(7) == "💻 Хост":
            self.set_host_password(item)

    def set_host_password(self, item):
        if not item.text(1).strip():
            QMessageBox.warning(self, "Пароль", "Сначала укажите адрес хоста.")
            return
        password, ok = QInputDialog.getText(
            self, "Пароль хоста", "Новый пароль (пустое значение удалит сохранённый пароль):",
            QLineEdit.EchoMode.Password
        )
        if not ok:
            return
        try:
            if password:
                existing = self.credential_store.get(item.text(1), item.text(2) or "4899")
                if existing and existing.username and existing.username.casefold() != item.text(3).casefold():
                    if QMessageBox.warning(
                        self, "Замена пароля", f"Для этого адреса уже сохранён пароль логина '{existing.username}'. "
                        "Новый пароль заменит его для всех записей этого адреса и порта. Продолжить?",
                        QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                        QMessageBox.StandardButton.No
                    ) != QMessageBox.StandardButton.Yes:
                        return
                self.credential_store.set(item.text(1), item.text(2) or "4899", item.text(3), password)
            else:
                existing = self.credential_store.get(item.text(1), item.text(2) or "4899")
                if existing and existing.username and existing.username.casefold() != item.text(3).casefold():
                    if QMessageBox.warning(
                        self, "Удаление пароля", f"Для этого адреса сохранён пароль логина '{existing.username}'. Удалить его?",
                        QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                        QMessageBox.StandardButton.No
                    ) != QMessageBox.StandardButton.Yes:
                        return
                self.credential_store.delete(item.text(1), item.text(2) or "4899")
            self.refresh_all_password_indicators()
        except Exception as e:
            QMessageBox.critical(self, "Ошибка хранилища", str(e))

    def import_legacy_credentials(self):
        path, _ = QFileDialog.getOpenFileName(self, "Импорт старых паролей", self.credentials_path, "JSON (*.json)")
        if not path:
            return
        if QMessageBox.warning(
            self, "Импорт паролей",
            "Каждое значение будет считаться паролем целиком, как в старом редакторе. "
            "Существующие записи Windows не перезаписываются. Исходный JSON и его копии "
            "останутся на диске в открытом виде. Продолжить?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No
        ) != QMessageBox.StandardButton.Yes:
            return
        try:
            with open(path, "r", encoding="utf-8") as f:
                entries = json.load(f)
            if not isinstance(entries, dict):
                raise ValueError("Ожидался JSON-объект адресов и паролей")
            imported = skipped = failed = 0
            for key, password in entries.items():
                try:
                    host, port = key.rsplit("|", 1)
                    if not isinstance(password, str) or not password:
                        skipped += 1
                    elif self.credential_store.get(host, port) is not None:
                        skipped += 1
                    else:
                        self.credential_store.set(host, port, "", password)
                        imported += 1
                except Exception:
                    failed += 1
            self.refresh_all_password_indicators()
            QMessageBox.information(self, "Импорт завершён", f"Перенесено: {imported}; пропущено: {skipped}; ошибок: {failed}.\nИсходные файлы не удалены.")
        except Exception as e:
            QMessageBox.critical(self, "Ошибка импорта", str(e))

    def refresh_all_password_indicators(self):
        def visit(parent):
            for i in range(parent.childCount()):
                item = parent.child(i)
                if item.text(7) == "💻 Хост":
                    self.refresh_password_indicator(item)
                visit(item)
        visit(self.tree.invisibleRootItem())

    def on_item_changed(self, item, column):
        row_data = item.data(0, Qt.ItemDataRole.UserRole) or {}
        row_data.update({
            'ИмяЗаписи': item.text(0),
            'Адрес': item.text(1),
            'Порт': item.text(2) or "4899",
            'Логин': item.text(3),
            'Домен': item.text(5),
            'ТипАвторизации': item.text(6) or "Radmin",
            'ЭтоГруппа': "1" if item.text(7) == "📁 Папка" else "0"
        })
        row_data.pop('Пароль', None)
        item.setData(0, Qt.ItemDataRole.UserRole, row_data)
        if column in (1, 2, 3) and row_data['ЭтоГруппа'] == "0":
            try:
                self.refresh_password_indicator(item)
            except Exception as e:
                QMessageBox.critical(self, "Ошибка хранилища", str(e))

    def create_tree_item(self, row_data):
        is_group = str(row_data.get("ЭтоГруппа", "0")) == "1"
        item = QTreeWidgetItem([
            row_data.get("ИмяЗаписи", ""),
            row_data.get("Адрес", "") if not is_group else "",
            str(row_data.get("Порт", "4899")) if not is_group else "",
            row_data.get("Логин", "") if not is_group else "",
            "",
            row_data.get("Домен", "") if not is_group else "",
            row_data.get("ТипАвторизации", "Radmin") if not is_group else "",
            "📁 Папка" if is_group else "💻 Хост",
            "?" if not is_group else ""
        ])
        row_data = dict(row_data)
        row_data.pop("Пароль", None)
        item.setData(0, Qt.ItemDataRole.UserRole, row_data)
        item.setFlags(item.flags() | Qt.ItemFlag.ItemIsEditable)
        return item

    def log(self, text):
        self.log_area.append(text)
        QApplication.processEvents()

    def build_tree_from_list(self, flat_list):
        self.tree.clear()
        items_map = {}
        for row in flat_list:
            row = dict(row)
            row.pop('Пароль', None)
            if 'Домен' not in row:
                row['Домен'] = ""
            if 'ТипАвторизации' not in row:
                row['ТипАвторизации'] = "Radmin"
            rec_id = str(row.get("ИДЗаписи", "0"))
            items_map[rec_id] = {"item": self.create_tree_item(row), "parent_id": str(row.get("ИДРодителя", "0"))}

        for node in items_map.values():
            p_id = node["parent_id"]
            if p_id in items_map and p_id != "0":
                items_map[p_id]["item"].addChild(node["item"])
            else:
                self.tree.addTopLevelItem(node["item"])
        self.tree.expandAll()
        self.refresh_all_password_indicators()

    # --- ЛОГИКА ИНТЕРФЕЙСА ---
    def add_item(self, is_group):
        name = "Новая папка" if is_group else "Новый хост"
        data = {"ИмяЗаписи": name, "ЭтоГруппа": "1" if is_group else "0", "Порт": 4899, "Пароль": "", "Домен": "", "ТипАвторизации": "Radmin"}
        item = self.create_tree_item(data)
        parent = self.tree.currentItem()
        if parent and parent.text(7) == "📁 Папка":
            parent.addChild(item)
            parent.setExpanded(True)
        else:
            self.tree.addTopLevelItem(item)

    def delete_item(self):
        for item in self.tree.selectedItems():
            (item.parent() or self.tree.invisibleRootItem()).removeChild(item)

    def filter_tree(self, text):
        text = text.lower()
        root = self.tree.invisibleRootItem()

        def filter_item(item):
            # Ищем по имени (0), IP (1) или логину (3)
            match = text in item.text(0).lower() or text in item.text(1).lower() or text in item.text(3).lower()
            child_match = False
            for i in range(item.childCount()):
                if filter_item(item.child(i)):
                    child_match = True

            show = match or child_match
            item.setHidden(not show)
            if text and child_match:
                item.setExpanded(True)
            return show

        for i in range(root.childCount()):
            filter_item(root.child(i))

    def add_to_favorites(self, item):
        root = self.tree.invisibleRootItem()
        fav_folder = next((root.child(i) for i in range(root.childCount()) if root.child(i).text(0) == "⭐ Избранное" and root.child(i).text(7) == "📁 Папка"), None)

        if not fav_folder:
            fav_data = {"ИмяЗаписи": "⭐ Избранное", "ЭтоГруппа": "1", "Порт": 4899, "Пароль": "", "Домен": "", "ТипАвторизации": "Radmin"}
            fav_folder = self.create_tree_item(fav_data)
            self.tree.insertTopLevelItem(0, fav_folder) # Добавляем в самый верх списка

        fav_item = self.create_tree_item(item.data(0, Qt.ItemDataRole.UserRole).copy())
        fav_folder.addChild(fav_item)
        fav_folder.setExpanded(True)
        self.tree.scrollToItem(fav_item)

    def set_credentials_for_folder(self, folder_item):
        """Задает логин и пароль для всех дочерних хостов в папке."""
        new_login, ok1 = QInputDialog.getText(self, "Массовое изменение", "Введите новый логин для всех хостов в папке:")
        if not ok1:
            return

        new_password, ok2 = QInputDialog.getText(self, "Массовое изменение", f"Введите новый пароль для логина '{new_login}':", QLineEdit.EchoMode.Password)
        if not ok2:
            return
        if not new_password:
            QMessageBox.warning(self, "Пароль", "Пустой пароль не сохраняется.")
            return

        # Блокируем сигналы, чтобы on_item_changed не вызывался для каждого элемента
        self.tree.blockSignals(True)

        items_updated = 0
        failed = 0
        def update_children(parent_item):
            nonlocal items_updated, failed
            for i in range(parent_item.childCount()):
                child = parent_item.child(i)
                # Если дочерний элемент - хост, меняем данные
                if child.text(7) == "💻 Хост":
                    try:
                        existing = self.credential_store.get(child.text(1), child.text(2) or "4899")
                        if existing and existing.username and existing.username.casefold() != new_login.casefold():
                            raise ValueError("A different username is already stored")
                        self.credential_store.set(child.text(1), child.text(2) or "4899", new_login, new_password)
                        child.setText(3, new_login)
                        row_data = child.data(0, Qt.ItemDataRole.UserRole) or {}
                        row_data['Логин'] = new_login
                        row_data.pop('Пароль', None)
                        child.setData(0, Qt.ItemDataRole.UserRole, row_data)
                        items_updated += 1
                    except Exception:
                        failed += 1
                # Если дочерний элемент - папка, рекурсивно идем вглубь
                elif child.text(7) == "📁 Папка":
                    update_children(child)

        update_children(folder_item)

        # Разблокируем сигналы
        self.tree.blockSignals(False)

        self.refresh_all_password_indicators()
        QMessageBox.information(self, "Готово", f"Обновлено хостов: {items_updated}; ошибок: {failed}.")

    def start_ping(self):
        hosts_to_ping = []
        root = self.tree.invisibleRootItem()

        def collect_hosts(parent_item):
            for i in range(parent_item.childCount()):
                child = parent_item.child(i)
                if child.text(7) == "💻 Хост" and child.text(1):
                    # Добавляем в список кортеж: (Элемент UI, IP, Порт)
                    hosts_to_ping.append((child, child.text(1), child.text(2) or 4899))
                collect_hosts(child)

        collect_hosts(root)

        if not hosts_to_ping: return

        self.progress_bar.setVisible(True)
        self.progress_bar.setMaximum(len(hosts_to_ping))
        self.progress_bar.setValue(0)
        self.btn_ping.setEnabled(False)

        # Запускаем проверку в фоновом потоке
        self.worker = PortCheckerWorker(hosts_to_ping)
        self.worker.status_updated.connect(self.update_ping_status)
        self.worker.progress_updated.connect(self.progress_bar.setValue)
        self.worker.finished.connect(self.ping_finished)
        self.worker.start()

    def update_ping_status(self, item, is_online):
        if is_online:
            item.setText(8, "В сети")
            item.setForeground(8, QBrush(QColor("green")))
        else:
            item.setText(8, "Недоступен")
            item.setForeground(8, QBrush(QColor("red")))

    def ping_finished(self):
        self.btn_ping.setEnabled(True)
        self.progress_bar.setVisible(False)
        QMessageBox.information(self, "Готово", "Проверка доступности завершена.")

    def open_mass_commands(self):
        selected = self.tree.selectedItems()
        if not selected:
            QMessageBox.warning(self, "Массовая команда", "Выберите хосты или папки в дереве.")
            return
        targets = []
        users = {}
        addresses = {}

        def collect(item):
            if item.text(7) == "💻 Хост":
                if item.text(6) != "Radmin":
                    raise ValueError("Для массовых команд поддерживается только авторизация Radmin.")
                target = Target(item.text(1).strip(), int(item.text(2) or "4899"))
                key = target.identity()
                username = item.text(3)
                if key in addresses and addresses[key].casefold() != target.host.casefold():
                    raise ValueError("Одному хосту соответствуют разные записи адреса. Выберите только одну.")
                if key in users and users[key] != username:
                    raise ValueError("Для одного адреса указаны разные логины. Выберите одну запись.")
                if key not in users:
                    targets.append(target)
                    users[key] = username
                    addresses[key] = target.host
            for i in range(item.childCount()):
                collect(item.child(i))

        try:
            for item in selected:
                collect(item)
            if not targets:
                raise ValueError("В выбранных элементах нет хостов.")
        except ValueError as e:
            QMessageBox.warning(self, "Массовая команда", str(e))
            return

        store = self.credential_store
        def credentials_for_target(target):
            credential = store.get(target.host, target.port)
            if credential is None or not credential.password:
                raise ValueError("No stored password")
            username = users[target.identity()] or credential.username
            if not username:
                raise ValueError("No username")
            if credential.username and credential.username.casefold() != username.casefold():
                raise ValueError("Stored username does not match the selected host")
            return username, credential.password

        show_mass_command_dialog(self, targets, credentials_for_target)

    # --- ЗАПУСК RADMIN (АВТОМАТИЗАЦИЯ) ---
    def open_context_menu(self, position):
        item = self.tree.itemAt(position)
        if not item:
            return

        menu = QMenu()

        # Контекстное меню для ПАПКИ
        if item.text(7) == "📁 Папка":
            action_set_creds = menu.addAction("🔑 Задать логин/пароль для всех хостов")
            action = menu.exec(self.tree.viewport().mapToGlobal(position))

            if action == action_set_creds:
                self.set_credentials_for_folder(item)
            return

        # Контекстное меню для ХОСТА
        if item.text(7) == "💻 Хост":
            a_full = menu.addAction("⚡ Управление")
            a_view = menu.addAction("👁 Просмотр (/noinput)")
            a_telnet = menu.addAction("📟 Telnet")
            a_file = menu.addAction("📁 Передача файлов")
            menu.addSeparator()
            a_fav = menu.addAction("⭐ Добавить в Избранное")
            a_password = menu.addAction("Задать пароль")

            action = menu.exec(self.tree.viewport().mapToGlobal(position))
            if not action: return

            if action == a_fav:
                self.add_to_favorites(item)
                return
            if action == a_password:
                self.set_host_password(item)
                return

            if not os.path.exists(self.radmin_path):
                QMessageBox.warning(self, "Ошибка", "Не найден Radmin.exe по пути: " + self.radmin_path)
                return

            temp_rpb = None
            try:
                with tempfile.NamedTemporaryFile(prefix="radmin_launcher_", suffix=".rpb", delete=False) as temp_file:
                    temp_rpb = temp_file.name
                self.save_to_rpb_file(temp_rpb)
            except Exception as e:
                try:
                    if temp_rpb:
                        os.unlink(temp_rpb)
                except OSError:
                    pass
                QMessageBox.critical(self, "Ошибка записи RPB", str(e))
                return
            rec_id = item.data(0, Qt.ItemDataRole.UserRole).get("ИДЗаписи")
            cmd_line = f'"{self.radmin_path}" /pbpath"{temp_rpb}" /pbid:{rec_id}'
            try:
                credential = self.get_host_credential(item)
            except Exception as e:
                QMessageBox.critical(self, "Ошибка хранилища", str(e))
                return
            username = item.text(3) or (credential.username if credential else "")
            password = credential.password if credential else ""

            self.log(f"[DEBUG] temp_rpb = {temp_rpb}")
            self.log(f"[DEBUG] rec_id = {rec_id}")
            self.log(f"[DEBUG] cmd_line = {cmd_line}")

            try:
                if action == a_full:
                    self.log(f"[INFO] Попытка открыть Управление для {item.text(0)} ({item.text(1)}:{item.text(2)})")
                    self.launch_radmin_and_autofill(cmd_line, username, password, auto_enter=True)
                elif action == a_view:
                    self.log(f"[INFO] Попытка открыть Просмотр для {item.text(0)}")
                    self.launch_radmin_and_autofill(cmd_line + " /noinput", username, password, auto_enter=True)
                elif action == a_telnet:
                    self.log(f"[INFO] Попытка открыть Telnet для {item.text(0)} ({item.text(1)}:{item.text(2)})")
                    self.launch_radmin_and_autofill(cmd_line + " /telnet", username, password, auto_enter=True)
                elif action == a_file:
                    self.log(f"[INFO] Попытка передать файл для {item.text(0)}")
                    self.launch_radmin_and_autofill(cmd_line + " /file", username, password, auto_enter=True)
            except Exception as e:
                self.log(f"[ERROR] Ошибка запуска: {e}")
                QMessageBox.critical(self, "Ошибка запуска", str(e))

    def launch_radmin_and_autofill(self, cmd_line, username, password, auto_enter=False):
        process = subprocess.Popen(cmd_line, shell=False)
        if not username or not password:
            return

        def worker():
            for _ in range(20):
                time.sleep(0.5)
                if self.autofill.try_autofill_foreground(username, password, auto_enter=auto_enter, process_id=process.pid):
                    self.log_message.emit("[INFO] Автозаполнил логин/пароль")
                    return
            self.log_message.emit("[WARN] Не удалось автозаполнить форму Radmin; введите данные вручную")

        threading.Thread(target=worker, daemon=True).start()

    # --- ЧТЕНИЕ И ЗАПИСЬ .RPB ---
    def load_rpb(self):
        path, _ = QFileDialog.getOpenFileName(self, "Открыть .rpb", "", "Radmin Book (*.rpb)")
        if not path: return

        try:
            with open(path, "rb") as f:
                data = f.read()

            if len(data) < 25: return
            offset = 25
            hosts = []

            while offset < len(data):
                page_index = data[offset:offset+128]
                offset += 128
                for i in range(128):
                    if offset + 6138 > len(data): break
                    seg = data[offset:offset+6138]
                    offset += 6138

                    if page_index[i] == 1:
                        hosts.append({
                            "ИДЗаписи": struct.unpack_from("<I", seg, 6112)[0],
                            "ИДРодителя": struct.unpack_from("<I", seg, 6120)[0],
                            "ЭтоГруппа": "1" if seg[6124] == 1 else "0",
                            "ИмяЗаписи": self.read_utf16(seg, 5104, 200),
                            "Адрес": self.read_utf16(seg, 4904, 200),
                            "Логин": self.read_utf16(seg, 5308, 200) or self.read_utf16_any(seg, [5320, 5340, 5360, 5380, 5400], 200),
                            "Домен": self.read_utf16(seg, 5508, 200),
                            "ТипАвторизации": "Radmin" if struct.unpack_from("<I", seg, 6108)[0] == 0 else "Windows",
                            "Порт": struct.unpack_from("<I", seg, 5304)[0]
                        })
            self.build_tree_from_list(hosts)
        except Exception as e:
            QMessageBox.critical(self, "Ошибка", f"Не удалось прочитать RPB:\n{e}")

    def save_rpb_dialog(self):
        path, _ = QFileDialog.getSaveFileName(self, "Сохранить .rpb", "addressbook.rpb", "Radmin Book (*.rpb)")
        if path:
            answer = QMessageBox.warning(
                self, "Сохранение RPB",
                "Файл будет создан заново: поля исходного RPB, не представленные в редакторе, "
                "могут быть потеряны. Рекомендуется сохранить в отдельный файл. Продолжить?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
            try:
                self.save_to_rpb_file(path)
            except Exception as e:
                QMessageBox.critical(self, "Ошибка записи RPB", str(e))
                return
            QMessageBox.information(self, "Успех", "Файл успешно сохранен!")

    def save_to_rpb_file(self, filepath):
        """Рекурсивно обходит дерево, пересчитывает ID и собирает бинарник"""
        flat_list = []
        updates = []

        def traverse(parent_item, parent_id):
            for i in range(parent_item.childCount()):
                child = parent_item.child(i)
                my_id = len(flat_list) + 1

                row_data = dict(child.data(0, Qt.ItemDataRole.UserRole) or {})
                row_data.update({
                    'ИмяЗаписи': child.text(0), 'Адрес': child.text(1),
                    'Порт': child.text(2) or "4899", 'Логин': child.text(3),
                    'Домен': child.text(5), 'ТипАвторизации': child.text(6) or "Radmin",
                    'ЭтоГруппа': "1" if child.text(7) == "📁 Папка" else "0",
                    'ИДЗаписи': my_id, 'ИДРодителя': parent_id
                })
                row_data.pop('Пароль', None)
                flat_list.append(row_data)
                updates.append((child, row_data))
                traverse(child, my_id)

        traverse(self.tree.invisibleRootItem(), 0)

        temp_path = None
        try:
            unknown_a = b'\x01\x00\x00\x00' + b'\x00' * 116
            unknown_b = b'\x02\x00\x00\x00\x02\x00\x00\x00\x03\x00\x00\x00' + b'\x00' * 2564
            header = bytes.fromhex("040000000000000000000000fa170000800000000100000001")

            total = len(flat_list)
            pages = math.ceil(total / 128) if total else 1

            directory = os.path.dirname(os.path.abspath(filepath))
            with tempfile.NamedTemporaryFile(mode="wb", dir=directory, suffix=".tmp", delete=False) as f:
                temp_path = f.name
                f.write(header)
                idx = 0
                for _ in range(pages):
                    in_page = min(128, total - idx)
                    f.write(bytearray([1] * in_page + [0] * (128 - in_page)))
                    for i in range(128):
                        seg = bytearray(6138)
                        if i < in_page:
                            row = flat_list[idx]
                            idx += 1
                            struct.pack_into("<I", seg, 0, 100)
                            struct.pack_into("<I", seg, 24, 1)
                            seg[28:148] = unknown_a
                            struct.pack_into("<I", seg, 148, 5)
                            seg[2328:4904] = unknown_b

                            struct.pack_into("<I", seg, 6112, int(row["ИДЗаписи"]))
                            struct.pack_into("<I", seg, 6120, int(row["ИДРодителя"]))
                            seg[6124] = 1 if row["ЭтоГруппа"] == "1" else 0

                            self.write_utf16(seg, 5104, row["ИмяЗаписи"])
                            self.write_utf16(seg, 4904, row["Адрес"])
                            self.write_utf16(seg, 5308, row["Логин"])
                            self.write_utf16(seg, 5508, row.get("Домен", ""))
                            struct.pack_into("<I", seg, 5304, int(row["Порт"]))
                            auth_type = row.get("ТипАвторизации", "Radmin")
                            if auth_type not in ("Radmin", "Windows"):
                                raise ValueError(f"Неизвестный тип авторизации: {auth_type}")
                            struct.pack_into("<I", seg, 6108, 0 if auth_type == "Radmin" else 1)
                        f.write(seg)
            os.replace(temp_path, filepath)
            temp_path = None
        finally:
            if temp_path is not None:
                try:
                    os.unlink(temp_path)
                except FileNotFoundError:
                    pass

        # ID должны соответствовать именно успешно записанному файлу Viewer.
        for child, row_data in updates:
            child.setData(0, Qt.ItemDataRole.UserRole, row_data)

    # --- ЧТЕНИЕ И ЗАПИСЬ CSV ---
    def load_csv(self):
        path, _ = QFileDialog.getOpenFileName(self, "Импорт CSV", "", "CSV Files (*.csv)")
        if not path: return
        try:
            with open(path, "r", encoding="utf-8-sig") as f:
                rows = list(csv.DictReader(f, delimiter=";"))
            if any(row.get("Пароль") for row in rows):
                answer = QMessageBox.warning(
                    self, "Пароли в CSV",
                    "CSV содержит пароли в открытом виде. Перенести их в Windows Credential Manager? "
                    "Существующие сохранённые пароли не будут перезаписаны; исходный CSV останется без изменений.",
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                    QMessageBox.StandardButton.No
                )
                if answer == QMessageBox.StandardButton.Yes:
                    failed = 0
                    for row in rows:
                        password = row.get("Пароль")
                        if not password or row.get("ЭтоГруппа") == "1":
                            continue
                        try:
                            host, port = row.get("Адрес", ""), row.get("Порт") or "4899"
                            if self.credential_store.get(host, port) is None:
                                self.credential_store.set(host, port, row.get("Логин", ""), password)
                        except Exception:
                            failed += 1
                    if failed:
                        QMessageBox.warning(self, "Импорт паролей", f"Не удалось перенести пароли для {failed} записей. Исходный CSV сохранён.")
            self.build_tree_from_list(rows)
        except Exception as e:
            QMessageBox.critical(self, "Ошибка", str(e))

    def save_csv(self):
        path, _ = QFileDialog.getSaveFileName(self, "Экспорт CSV", "hosts.csv", "CSV Files (*.csv)")
        if not path: return
        if os.path.exists(path) and QMessageBox.warning(
            self, "Перезапись CSV", "Файл будет перезаписан. Пароли и другие неэкспортируемые поля из старого файла будут потеряны. Продолжить?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No
        ) != QMessageBox.StandardButton.Yes:
            return

        flat_list = []
        def traverse(parent_item, parent_id):
            for i in range(parent_item.childCount()):
                child = parent_item.child(i)
                row = dict(child.data(0, Qt.ItemDataRole.UserRole) or {})
                row.update({"ИДЗаписи": len(flat_list) + 1, "ИДРодителя": parent_id})
                flat_list.append(row)
                traverse(child, row["ИДЗаписи"])
        traverse(self.tree.invisibleRootItem(), 0)

        temp_path = None
        try:
            with tempfile.NamedTemporaryFile(mode="w", newline="", encoding="utf-8-sig", dir=os.path.dirname(os.path.abspath(path)), delete=False) as f:
                temp_path = f.name
                writer = csv.DictWriter(f, fieldnames=["ИДЗаписи", "ИДРодителя", "ЭтоГруппа", "ИмяЗаписи", "Адрес", "Порт", "Логин", "Домен", "ТипАвторизации"], delimiter=";", extrasaction="ignore")
                writer.writeheader()
                writer.writerows(flat_list)
            os.replace(temp_path, path)
            temp_path = None
        except Exception as e:
            QMessageBox.critical(self, "Ошибка", str(e))
        finally:
            if temp_path:
                try:
                    os.unlink(temp_path)
                except OSError:
                    pass

if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = RadminUltimateEditor()
    window.show()
    sys.exit(app.exec())
