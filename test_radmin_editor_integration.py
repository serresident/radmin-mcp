import csv
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QApplication, QInputDialog, QFileDialog, QMessageBox


spec = importlib.util.spec_from_file_location("radmin_editor", Path(__file__).with_name("radmin_desktop.py"))
editor_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(editor_module)


class FakeCredential:
    def __init__(self, username, password):
        self.username = username
        self.password = password


class FakeStore:
    def __init__(self):
        self.values = {}

    def get(self, host, port):
        return self.values.get((host.lower(), int(port)))

    def set(self, host, port, username, password):
        self.values[(host.lower(), int(port))] = FakeCredential(username, password)

    def delete(self, host, port):
        return self.values.pop((host.lower(), int(port)), None) is not None


class EditorIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.store = FakeStore()
        with patch.object(editor_module, "CredentialStore", return_value=self.store):
            self.window = editor_module.RadminUltimateEditor()
        self.addCleanup(self.window.close)
        self.window.build_tree_from_list([{
            "ИДЗаписи": "1", "ИДРодителя": "0", "ЭтоГруппа": "0",
            "ИмяЗаписи": "PC", "Адрес": "pc.example", "Порт": "4899",
            "Логин": "admin", "ТипАвторизации": "Radmin", "Пароль": "old plaintext",
        }])
        self.item = self.window.tree.topLevelItem(0)

    def test_password_is_not_shown_or_exported(self):
        with patch.object(QInputDialog, "getText", return_value=("a:secret", True)):
            self.window.set_host_password(self.item)
        self.assertEqual(self.store.get("pc.example", 4899).password, "a:secret")
        self.assertEqual(self.item.text(4), "Установлен")
        self.assertNotIn("Пароль", self.item.data(0, Qt.ItemDataRole.UserRole))
        with tempfile.TemporaryDirectory() as temp:
            path = str(Path(temp) / "export.csv")
            with patch.object(QFileDialog, "getSaveFileName", return_value=(path, "")):
                self.window.save_csv()
            with open(path, encoding="utf-8-sig", newline="") as f:
                text = f.read()
            self.assertNotIn("Пароль", text)
            self.assertNotIn("secret", text)
            self.assertNotIn("old plaintext", text)
            self.assertEqual(len(list(csv.DictReader(text.splitlines(), delimiter=";"))), 1)

    def test_mass_targets_use_store_without_exposing_password_in_tree(self):
        self.store.set("pc.example", 4899, "admin", "secret")
        self.item.setSelected(True)
        captured = []

        def show(parent, targets, provider):
            captured.append((targets, provider(targets[0])))

        with patch.object(editor_module, "show_mass_command_dialog", side_effect=show):
            self.window.open_mass_commands()
        self.assertEqual(captured[0][0][0].host, "pc.example")
        self.assertEqual(captured[0][1], ("admin", "secret"))
        self.assertNotIn("secret", self.item.text(4))

    def test_other_user_cannot_silently_replace_or_use_password(self):
        self.store.set("pc.example", 4899, "first", "first-password")
        self.item.setText(3, "second")
        self.assertIsNone(self.window.get_host_credential(self.item))
        with patch.object(QInputDialog, "getText", return_value=("second-password", True)), \
             patch.object(QMessageBox, "warning") as warning:
            self.window.set_host_password(self.item)
        warning.assert_called_once()
        self.assertEqual(self.store.get("pc.example", 4899).password, "first-password")

    def test_export_assigns_unique_hierarchy_ids(self):
        folder = self.window.create_tree_item({"ИмяЗаписи": "folder", "ЭтоГруппа": "1"})
        self.window.tree.addTopLevelItem(folder)
        folder.addChild(self.window.create_tree_item({
            "ИмяЗаписи": "nested", "ЭтоГруппа": "0", "Адрес": "nested.example",
            "Порт": "4899", "Логин": "admin", "ТипАвторизации": "Radmin",
        }))
        with tempfile.TemporaryDirectory() as temp:
            path = str(Path(temp) / "book.csv")
            with patch.object(QFileDialog, "getSaveFileName", return_value=(path, "")):
                self.window.save_csv()
            with open(path, encoding="utf-8-sig", newline="") as f:
                rows = list(csv.DictReader(f, delimiter=";"))
        self.assertEqual([row["ИДЗаписи"] for row in rows], ["1", "2", "3"])
        self.assertEqual(rows[2]["ИДРодителя"], "2")


if __name__ == "__main__":
    unittest.main()
