import ast
import math
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest import mock


SOURCE = Path(__file__).with_name("radmin_desktop.py")


class Role:
    UserRole = 0


class Qt:
    ItemDataRole = Role


class Item:
    def __init__(self, columns=None, children=(), data=None):
        self.columns = columns or []
        self.children = list(children)
        self.row = data or {}

    def childCount(self):
        return len(self.children)

    def child(self, index):
        return self.children[index]

    def text(self, index):
        return self.columns[index]

    def data(self, column, role):
        return self.row

    def setData(self, column, role, value):
        self.row = value


class Tree:
    def __init__(self, root):
        self.root = root

    def invisibleRootItem(self):
        return self.root


class Dialog:
    path = ""

    @classmethod
    def getSaveFileName(cls, *args):
        return cls.path, ""

    @classmethod
    def getOpenFileName(cls, *args):
        return cls.path, ""


class MessageBox:
    class StandardButton:
        Yes = 1
        No = 2

    answer = StandardButton.Yes
    messages = []

    @classmethod
    def warning(cls, *args):
        cls.messages.append(("warning", args))
        return cls.answer

    @classmethod
    def critical(cls, *args):
        cls.messages.append(("critical", args))

    @classmethod
    def information(cls, *args):
        cls.messages.append(("information", args))


def load_editor_methods():
    module = ast.parse(SOURCE.read_text(encoding="utf-8"))
    editor = next(node for node in module.body if isinstance(node, ast.ClassDef) and node.name == "RadminUltimateEditor")
    names = {"save_to_rpb_file", "save_rpb_dialog", "load_rpb", "read_utf16", "read_utf16_any", "write_utf16", "open_context_menu"}
    editor.body = [node for node in editor.body if isinstance(node, ast.FunctionDef) and node.name in names]
    editor.bases = []
    isolated = ast.Module(body=[editor], type_ignores=[])
    namespace = dict(os=os, math=math, tempfile=tempfile, struct=struct, Qt=Qt,
                     QFileDialog=Dialog, QMessageBox=MessageBox)
    exec(compile(isolated, str(SOURCE), "exec"), namespace)
    return namespace["RadminUltimateEditor"], namespace


Editor, NAMESPACE = load_editor_methods()


def host(name="host", auth="Radmin", port="4899", data=None):
    return Item([name, "example.invalid", port, "login", "password", "domain", auth, "💻 Хост"], data=data)


class RpbSaveTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = os.path.join(self.temp.name, "book.rpb")
        self.editor = Editor()
        MessageBox.messages = []
        MessageBox.answer = MessageBox.StandardButton.Yes
        Dialog.path = self.path

    def set_items(self, *items):
        self.editor.tree = Tree(Item(children=items))

    def read_records(self):
        rows = []
        self.editor.build_tree_from_list = rows.extend
        self.editor.load_rpb()
        return rows

    def test_round_trip_auth_hierarchy_and_pages(self):
        folder = Item(["folder", "", "", "", "", "", "", "📁 Папка"],
                      [host("radmin"), host("windows", "Windows")])
        self.set_items(folder, *(host(str(i)) for i in range(127)))
        self.editor.save_to_rpb_file(self.path)
        rows = self.read_records()
        self.assertEqual(len(rows), 130)
        self.assertEqual([row["ТипАвторизации"] for row in rows[1:3]], ["Radmin", "Windows"])
        self.assertEqual([row["ИДРодителя"] for row in rows[1:3]], [1, 1])
        self.assertEqual(folder.children[1].row["ИДЗаписи"], 3)
        self.assertEqual(rows[3]["ИмяЗаписи"], "0")

    def test_failure_preserves_original_and_ids(self):
        item = host(port="not a number", data={"ИДЗаписи": 55})
        self.set_items(item)
        Path(self.path).write_bytes(b"original")
        with self.assertRaises(ValueError):
            self.editor.save_to_rpb_file(self.path)
        self.assertEqual(Path(self.path).read_bytes(), b"original")
        self.assertEqual(item.row, {"ИДЗаписи": 55})
        self.assertEqual(os.listdir(self.temp.name), ["book.rpb"])

    def test_unknown_auth_is_rejected(self):
        self.set_items(host(auth="other"))
        with self.assertRaises(ValueError):
            self.editor.save_to_rpb_file(self.path)
        self.assertEqual(os.listdir(self.temp.name), [])

    def test_long_address_is_rejected_without_replacing_original(self):
        item = host()
        item.columns[1] = "a" * 100
        self.set_items(item)
        Path(self.path).write_bytes(b"original")
        with self.assertRaises(ValueError):
            self.editor.save_to_rpb_file(self.path)
        self.assertEqual(Path(self.path).read_bytes(), b"original")

    def test_replace_failure_preserves_original_and_ids(self):
        item = host(data={"ИДЗаписи": 42})
        self.set_items(item)
        Path(self.path).write_bytes(b"original")
        with mock.patch.object(os, "replace", side_effect=PermissionError("locked")):
            with self.assertRaises(PermissionError):
                self.editor.save_to_rpb_file(self.path)
        self.assertEqual(Path(self.path).read_bytes(), b"original")
        self.assertEqual(item.row, {"ИДЗаписи": 42})
        self.assertEqual(os.listdir(self.temp.name), ["book.rpb"])

    def test_dialog_reports_failure_without_success(self):
        self.set_items(host(port="bad"))
        self.editor.save_rpb_dialog()
        self.assertEqual([message[0] for message in MessageBox.messages], ["warning", "critical"])

    def test_dialog_can_cancel_loss_warning(self):
        self.set_items(host())
        MessageBox.answer = MessageBox.StandardButton.No
        self.editor.save_rpb_dialog()
        self.assertFalse(os.path.exists(self.path))
        self.assertEqual([message[0] for message in MessageBox.messages], ["warning"])

    def test_dialog_reports_success_after_save(self):
        self.set_items(host())
        self.editor.save_rpb_dialog()
        self.assertEqual([message[0] for message in MessageBox.messages], ["warning", "information"])
        self.assertTrue(os.path.isfile(self.path))

    def test_viewer_does_not_launch_on_save_failure(self):
        item = host()
        action = object()

        class Menu:
            def addAction(self, *args):
                return action

            def addSeparator(self):
                pass

            def exec(self, *args):
                return action

        class ViewerTree:
            def itemAt(self, position):
                return item

            def viewport(self):
                return self

            def mapToGlobal(self, position):
                return position

        self.editor.tree = ViewerTree()
        self.editor.radmin_path = self.path
        Path(self.path).touch()
        self.editor.save_to_rpb_file = mock.Mock(side_effect=OSError("write failed"))
        self.editor.launch_radmin_and_autofill = mock.Mock()
        # Use distinct actions so the selected operation is not Favorites.
        with mock.patch.dict(NAMESPACE, {"QMenu": Menu}):
            with mock.patch.object(Menu, "addAction", side_effect=[action, object(), object(), object(), object(), object()]):
                self.editor.open_context_menu(None)
        self.editor.launch_radmin_and_autofill.assert_not_called()
        self.assertEqual([message[0] for message in MessageBox.messages], ["critical"])

    def test_viewer_uses_saved_file_and_updated_id(self):
        item = host(data={"ИДЗаписи": 42})
        self.set_items(item)
        action = object()

        class Menu:
            def addAction(self, *args):
                return action

            def addSeparator(self):
                pass

            def exec(self, *args):
                return action

        self.editor.tree.itemAt = lambda position: item
        self.editor.tree.viewport = lambda: self.editor.tree
        self.editor.tree.mapToGlobal = lambda position: position
        self.editor.radmin_path = self.path
        Path(self.path).touch()
        self.editor.log = mock.Mock()
        self.editor.get_host_credential = mock.Mock(return_value=None)
        self.editor.launch_radmin_and_autofill = mock.Mock()
        with mock.patch.dict(NAMESPACE, {"QMenu": Menu}), \
             mock.patch.object(Menu, "addAction", side_effect=[action, object(), object(), object(), object(), object()]), \
             mock.patch.object(tempfile, "gettempdir", return_value=self.temp.name):
            self.editor.open_context_menu(None)
        matches = list(Path(self.temp.name).glob("radmin_launcher_*.rpb"))
        self.assertEqual(len(matches), 1)
        temp_rpb = str(matches[0])
        self.assertTrue(os.path.isfile(temp_rpb))
        self.assertEqual(item.row["ИДЗаписи"], 1)
        command = self.editor.launch_radmin_and_autofill.call_args.args[0]
        self.assertIn(f'/pbpath"{temp_rpb}" /pbid:1', command)
        Dialog.path = temp_rpb
        self.assertEqual(self.read_records()[0]["ИДЗаписи"], 1)


if __name__ == "__main__":
    unittest.main()
