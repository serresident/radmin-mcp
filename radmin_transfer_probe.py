"""Read-only snapshot of Radmin file-transfer controls, with no external packages.

No key presses, window activation, process-memory access, or file operations are
sent to Radmin. Password edit controls are never queried for their contents.
Window handles and BASECLASS suffixes are session-specific, not stable IDs.
"""

import argparse
import ctypes
import json
import os
from ctypes import wintypes as w
from pathlib import Path


class Probe:
    def __init__(self, timeout=300):
        if os.name != "nt":
            raise OSError("This diagnostic requires Windows")
        self.timeout = timeout
        self.user = ctypes.WinDLL("user32", use_last_error=True)
        self.kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        self.callback_type = ctypes.WINFUNCTYPE(w.BOOL, w.HWND, w.LPARAM)
        self._signature(self.user, "EnumWindows", [self.callback_type, w.LPARAM], w.BOOL)
        self._signature(self.user, "EnumChildWindows", [w.HWND, self.callback_type, w.LPARAM], w.BOOL)
        self._signature(self.user, "GetWindowThreadProcessId", [w.HWND, ctypes.POINTER(w.DWORD)], w.DWORD)
        self._signature(self.user, "GetClassNameW", [w.HWND, w.LPWSTR, ctypes.c_int], ctypes.c_int)
        self._signature(self.user, "GetWindowTextW", [w.HWND, w.LPWSTR, ctypes.c_int], ctypes.c_int)
        self._signature(self.user, "GetParent", [w.HWND], w.HWND)
        self._signature(self.user, "GetWindowRect", [w.HWND, ctypes.POINTER(w.RECT)], w.BOOL)
        self._signature(self.user, "GetDlgCtrlID", [w.HWND], ctypes.c_int)
        self._signature(self.user, "GetWindowLongW", [w.HWND, ctypes.c_int], w.LONG)
        for name in ("IsWindowVisible", "IsWindowEnabled", "IsIconic", "IsHungAppWindow"):
            self._signature(self.user, name, [w.HWND], w.BOOL)
        self._signature(self.user, "SendMessageTimeoutW",
                        [w.HWND, w.UINT, w.WPARAM, w.LPARAM, w.UINT, w.UINT,
                         ctypes.POINTER(ctypes.c_size_t)], ctypes.c_ssize_t)
        self._signature(self.kernel, "OpenProcess", [w.DWORD, w.BOOL, w.DWORD], w.HANDLE)
        self._signature(self.kernel, "CloseHandle", [w.HANDLE], w.BOOL)
        self._signature(self.kernel, "QueryFullProcessImageNameW",
                        [w.HANDLE, w.DWORD, w.LPWSTR, ctypes.POINTER(w.DWORD)], w.BOOL)

    @staticmethod
    def _signature(library, name, arguments, result):
        function = getattr(library, name)
        function.argtypes = arguments
        function.restype = result

    def enum(self, parent=None):
        handles = []

        @self.callback_type
        def callback(hwnd, _):
            handles.append(hwnd)
            return True

        if parent is None:
            self.user.EnumWindows(callback, 0)
        else:
            self.user.EnumChildWindows(parent, callback, 0)
        return handles

    def process_id(self, hwnd):
        pid = w.DWORD()
        self.user.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        return pid.value

    def process_path(self, pid):
        process = self.kernel.OpenProcess(0x1000, False, pid)
        if not process:
            return None
        try:
            buffer = ctypes.create_unicode_buffer(32768)
            length = w.DWORD(len(buffer))
            if self.kernel.QueryFullProcessImageNameW(process, 0, buffer, ctypes.byref(length)):
                return buffer.value
        finally:
            self.kernel.CloseHandle(process)
        return None

    def text(self, hwnd, class_name):
        style = self.user.GetWindowLongW(hwnd, -16) & 0xFFFFFFFF
        if class_name.lower() == "edit" and style & 0x20:
            return {"text": "<password omitted>"}
        if class_name == "ComboBox" and style & 0x30 and not style & 0x200:
            # Owner-drawn combos without CBS_HASSTRINGS return item data rather
            # than a string for WM_GETTEXT. Read their embedded Edit instead.
            return {"text": None, "text_note": "Owner-drawn combo; use its Edit child"}
        buffer = ctypes.create_unicode_buffer(4096)
        if class_name in ("Edit", "ComboBox", "ComboBoxEx32", "Static"):
            # WM_GETTEXT is a system message: Windows marshals the buffer across
            # processes. LVM_GETITEMTEXT/TB_GETBUTTON are NOT safe in this manner.
            result = self.query(hwnd, 0x000D, len(buffer), ctypes.addressof(buffer))
            if "error" in result:
                return {"text": None, "text_error": result["error"]}
        else:
            self.user.GetWindowTextW(hwnd, buffer, len(buffer))
        return {"text": buffer.value}

    def query(self, hwnd, message, wp=0, lp=0):
        result = ctypes.c_size_t()
        ctypes.set_last_error(0)
        # SMTO_BLOCK | SMTO_ABORTIFHUNG; only read-only messages are used below.
        ok = self.user.SendMessageTimeoutW(hwnd, message, wp, lp, 3, self.timeout, ctypes.byref(result))
        if not ok:
            return {"error": ctypes.get_last_error() or "timeout or inaccessible window"}
        return {"value": ctypes.c_ssize_t(result.value).value}

    def control(self, hwnd):
        class_name = ctypes.create_unicode_buffer(256)
        self.user.GetClassNameW(hwnd, class_name, len(class_name))
        rect = w.RECT()
        self.user.GetWindowRect(hwnd, ctypes.byref(rect))
        result = {"hwnd": hex(hwnd), "parent": hex(self.user.GetParent(hwnd) or 0),
                  "class": class_name.value, "control_id": self.user.GetDlgCtrlID(hwnd),
                  "visible": bool(self.user.IsWindowVisible(hwnd)),
                  "enabled": bool(self.user.IsWindowEnabled(hwnd)),
                  "rect": [rect.left, rect.top, rect.right, rect.bottom],
                  "style": hex(self.user.GetWindowLongW(hwnd, -16) & 0xFFFFFFFF)}
        result.update(self.text(hwnd, class_name.value))
        if class_name.value == "SysListView32":
            result["item_count"] = self.query(hwnd, 0x1004)  # LVM_GETITEMCOUNT
            result["selected_count"] = self.query(hwnd, 0x1032)  # LVM_GETSELECTEDCOUNT
            selected = self.query(hwnd, 0x100C, -1, 2)
            if "value" in selected:
                selected["value"] = ctypes.c_int32(selected["value"]).value
            result["first_selected_index"] = selected
        elif class_name.value == "ToolbarWindow32":
            result["button_count"] = self.query(hwnd, 0x0418)  # TB_BUTTONCOUNT
            commands = {}
            for name, command in (("transfer", 2070), ("refresh", 40173)):
                index = self.query(hwnd, 0x0419, command)  # TB_COMMANDTOINDEX
                if "value" in index:
                    index["value"] = ctypes.c_int32(index["value"]).value
                state = self.query(hwnd, 0x0412, command)  # TB_GETSTATE
                if "value" in state:
                    state["value"] = ctypes.c_int32(state["value"]).value
                commands[name] = {"command_id": command, "button_index": index, "state": state}
            result["commands"] = commands
        elif class_name.value in ("ComboBox", "ComboBoxEx32"):
            result["selected_index"] = self.query(hwnd, 0x0147)  # CB_GETCURSEL
        return result

    def snapshot(self, pid=None, hwnd=None):
        windows = self.enum()
        if hwnd is not None:
            if hwnd not in windows:
                raise ValueError("The requested handle is not a current top-level window")
            windows = [hwnd]
        paths = {}
        result = []
        for root in windows:
            owner = self.process_id(root)
            if pid is not None and pid != owner:
                continue
            if owner not in paths:
                paths[owner] = self.process_path(owner)
            executable = paths[owner]
            if not executable or Path(executable).name.lower() != "radmin.exe":
                continue
            children = self.enum(root)
            classes = []
            for child in children:
                buffer = ctypes.create_unicode_buffer(256)
                self.user.GetClassNameW(child, buffer, len(buffer))
                classes.append(buffer.value)
            if classes.count("SysListView32") != 2 or classes.count("ComboBoxEx32") != 2:
                continue
            controls = [self.control(child) for child in children]
            result.append({"window": self.control(root), "pid": owner, "executable": executable,
                           "minimized": bool(self.user.IsIconic(root)),
                           "hung": bool(self.user.IsHungAppWindow(root)),
                           "panes": infer_panes(controls), "controls": controls})
        return {"mode": "read-only", "file_transfer_windows": result}


def infer_panes(controls):
    """Report associations only when unambiguous, never guess from enumeration order."""
    lists = [c for c in controls if c["class"] == "SysListView32"]
    edits = [c for c in controls if c["class"] == "Edit"]
    toolbars = [c for c in controls if c["class"] == "ToolbarWindow32"]
    if len(lists) != 2 or len(edits) != 2:
        return {"identified": False, "reason": "Expected two file lists and two path edits"}
    # A minimized/off-desktop window has collapsed rectangles. Such geometry
    # cannot reliably tell us which pane is local and which is remote.
    if any(c["rect"][2] <= c["rect"][0] or c["rect"][3] <= c["rect"][1] for c in lists):
        return {"identified": False, "reason": "Collapsed pane geometry; restore the window and probe again"}
    lists.sort(key=lambda c: c["rect"][0])
    if lists[0]["rect"][2] > lists[1]["rect"][0]:
        return {"identified": False, "reason": "File lists overlap horizontally"}
    pairs = []
    used = set()
    for side, listing in zip(("local", "remote"), lists):
        left, _, right, _ = listing["rect"]
        candidates = [e for e in edits if left <= (e["rect"][0] + e["rect"][2]) / 2 < right
                      and e["rect"][3] <= listing["rect"][1]]
        if len(candidates) != 1 or candidates[0]["hwnd"] in used:
            return {"identified": False, "reason": "Path edit cannot be uniquely associated with a file list"}
        edit = candidates[0]
        used.add(edit["hwnd"])
        pairs.append({"side": side, "list_hwnd": listing["hwnd"], "path_edit_hwnd": edit["hwnd"],
                      "path": edit.get("text"), "item_count": listing.get("item_count"),
                      "selected_count": listing.get("selected_count")})
        candidates = [t for t in toolbars if left <= (t["rect"][0] + t["rect"][2]) / 2 < right
                      and t["rect"][3] <= listing["rect"][1]]
        if len(candidates) == 1:
            toolbar = candidates[0]
            pairs[-1].update({"toolbar_hwnd": toolbar["hwnd"], "toolbar_parent": toolbar["parent"],
                              "commands": toolbar.get("commands")})
    return {"identified": True, "basis": "Native Radmin left-local/right-remote layout", "panes": pairs}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pid", type=int, help="Restrict inspection to one Radmin process")
    parser.add_argument("--hwnd", type=lambda value: int(value, 0), help="Inspect one top-level handle")
    args = parser.parse_args()
    print(json.dumps(Probe().snapshot(args.pid, args.hwnd), ensure_ascii=True, indent=2))
