import copy
import struct
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

from inspect_radmin import inspect, parse_accelerators, parse_menu
from radmin_transfer_probe import Probe, infer_panes


def controls():
    return [
        {"class": "SysListView32", "hwnd": "0x10", "parent": "0x1", "rect": [0, 50, 400, 500],
         "item_count": {"value": 5}, "selected_count": {"value": 2}},
        {"class": "SysListView32", "hwnd": "0x20", "parent": "0x2", "rect": [410, 50, 810, 500],
         "item_count": {"value": 8}, "selected_count": {"value": 0}},
        {"class": "Edit", "hwnd": "0x11", "rect": [150, 5, 390, 25], "text": "H:\\"},
        {"class": "Edit", "hwnd": "0x21", "rect": [560, 5, 800, 25], "text": "C:\\"},
        {"class": "ToolbarWindow32", "hwnd": "0x12", "parent": "0x100", "rect": [0, 28, 170, 48],
         "commands": {"transfer": {"command_id": 2070}}},
        {"class": "ToolbarWindow32", "hwnd": "0x22", "parent": "0x200", "rect": [410, 28, 580, 48],
         "commands": {"transfer": {"command_id": 2070}}},
    ]


class PaneTests(unittest.TestCase):
    def test_identifies_paths_lists_and_toolbar_context(self):
        panes = infer_panes(controls())
        self.assertTrue(panes["identified"])
        local, remote = panes["panes"]
        self.assertEqual((local["side"], local["path"], local["toolbar_parent"]), ("local", "H:\\", "0x100"))
        self.assertEqual((remote["side"], remote["path"], remote["list_hwnd"]), ("remote", "C:\\", "0x20"))

    def test_enumeration_order_does_not_identify_side(self):
        items = controls()
        self.assertEqual(infer_panes(items), infer_panes(list(reversed(items))))

    def test_missing_and_extra_controls_are_not_guessed(self):
        items = controls()
        self.assertFalse(infer_panes(items[1:])["identified"])
        items.append({"class": "Edit", "hwnd": "0x99", "rect": [0, 0, 200, 20]})
        self.assertFalse(infer_panes(items)["identified"])

    def test_collapsed_minimized_geometry_is_rejected(self):
        items = controls()
        items[0]["rect"] = [-25600, -25542, -25600, -25542]
        self.assertFalse(infer_panes(items)["identified"])

    def test_overlapping_lists_are_rejected(self):
        items = controls()
        items[1]["rect"][0] = 350
        self.assertFalse(infer_panes(items)["identified"])

    def test_path_outside_list_column_is_not_guessed(self):
        items = controls()
        items[2]["rect"] = [900, 5, 1000, 25]
        self.assertFalse(infer_panes(items)["identified"])

    def test_fixture_is_not_mutated(self):
        items = controls()
        before = copy.deepcopy(items)
        infer_panes(items)
        self.assertEqual(items, before)

    def test_password_and_ownerdrawn_combo_text_are_never_read(self):
        probe = Probe.__new__(Probe)
        probe.user = SimpleNamespace(GetWindowLongW=Mock(return_value=0x20))
        probe.query = Mock(side_effect=AssertionError("Must not query content"))
        self.assertEqual(probe.text(123, "Edit")["text"], "<password omitted>")
        probe.user.GetWindowLongW.return_value = 0x13
        self.assertIsNone(probe.text(123, "ComboBox")["text"])
        probe.query.assert_not_called()


class ResourceTests(unittest.TestCase):
    def test_standard_menu_commands_and_popup_termination(self):
        text = lambda value: value.encode("utf-16le") + b"\0\0"
        payload = struct.pack("<HHH", 0, 0, 0x90) + text("Files")
        payload += struct.pack("<HH", 0x80, 2070) + text("Transfer\tF5")
        menu = parse_menu(payload)
        self.assertEqual(menu["items"][0]["children"][0]["command"], 2070)

    def test_extended_menu_is_explicitly_unsupported(self):
        self.assertTrue(parse_menu(struct.pack("<HH", 1, 4))["unsupported"])

    def test_accelerator_modifiers_and_last_entry(self):
        entries = parse_accelerators(struct.pack("<HHHH", 0x85, 0x74, 2070, 0))
        self.assertEqual(len(entries), 1)
        self.assertTrue(entries[0]["shift"])
        self.assertFalse(entries[0]["control"])
        self.assertEqual(entries[0]["command"], 2070)

    @unittest.skipUnless(Path(r"C:\Program Files (x86)\Radmin Viewer 3\Radmin.exe").is_file(), "Radmin not installed")
    def test_installed_transfer_menu_has_expected_command(self):
        report = inspect(r"C:\Program Files (x86)\Radmin Viewer 3\Radmin.exe")
        menu = next(s for s in report["resources"] if s.get("menu_id") == 175)
        items = menu["menu"]["items"][0]["children"]
        transfer = next(item for item in items if item["command"] == 2070)
        self.assertIn("F5", transfer["text"])


if __name__ == "__main__":
    unittest.main()
