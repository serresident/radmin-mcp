"""Find crypto/API anchors in read-only pages of a loaded Radmin image.

This is a code/constant scan, not a memory dump or session interception.
No debugger attachment, hooks, injected code, process writes, heap scans,
credentials, registry access, or key extraction. Requires normal read access.
"""

import argparse
import ctypes
import json
import os
from ctypes import wintypes as w
from pathlib import Path

from inspect_radmin import inspect
from radmin_protocol import API_NAMES, CRYPTO_ANCHORS


def readable_code_or_constant(state, protection):
    return state == 0x1000 and not (protection & 0x100) and (protection & 0xFF) in (2, 0x10, 0x20)


def scan_loaded(pid, region_consumer=None):
    if os.name != "nt":
        raise OSError("Loaded-image inspection requires Windows")
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        raise ValueError("Specify a valid process ID")
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)

    def signature(library, name, args, result):
        function = getattr(library, name)
        function.argtypes, function.restype = args, result
        return function

    class ModuleInfo(ctypes.Structure):
        _fields_ = [("base", ctypes.c_void_p), ("size", w.DWORD), ("entry", ctypes.c_void_p)]

    class Region(ctypes.Structure):
        _fields_ = [("base", ctypes.c_void_p), ("allocation_base", ctypes.c_void_p),
                    ("allocation_protection", w.DWORD), ("size", ctypes.c_size_t),
                    ("state", w.DWORD), ("protection", w.DWORD), ("kind", w.DWORD)]

    open_process = signature(kernel, "OpenProcess", [w.DWORD, w.BOOL, w.DWORD], w.HANDLE)
    close = signature(kernel, "CloseHandle", [w.HANDLE], w.BOOL)
    image_name = signature(kernel, "QueryFullProcessImageNameW",
                           [w.HANDLE, w.DWORD, w.LPWSTR, ctypes.POINTER(w.DWORD)], w.BOOL)
    modules = signature(psapi, "EnumProcessModulesEx",
                        [w.HANDLE, ctypes.POINTER(w.HMODULE), w.DWORD, ctypes.POINTER(w.DWORD), w.DWORD], w.BOOL)
    module_name = signature(psapi, "GetModuleFileNameExW", [w.HANDLE, w.HMODULE, w.LPWSTR, w.DWORD], w.DWORD)
    module_info = signature(psapi, "GetModuleInformation",
                            [w.HANDLE, w.HMODULE, ctypes.POINTER(ModuleInfo), w.DWORD], w.BOOL)
    query = signature(kernel, "VirtualQueryEx",
                      [w.HANDLE, ctypes.c_void_p, ctypes.POINTER(Region), ctypes.c_size_t], ctypes.c_size_t)
    read = signature(kernel, "ReadProcessMemory",
                     [w.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                      ctypes.POINTER(ctypes.c_size_t)], w.BOOL)

    # PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, with no write/operation rights.
    process = open_process(0x410, False, pid)
    if not process:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        buffer = ctypes.create_unicode_buffer(32768)
        length = w.DWORD(len(buffer))
        if not image_name(process, 0, buffer, ctypes.byref(length)):
            raise ctypes.WinError(ctypes.get_last_error())
        path = buffer.value
        if Path(path).name.lower() not in ("radmin.exe", "rserver3.exe"):
            raise ValueError("Only an explicitly selected Radmin Viewer/Server image can be inspected")
        handles = (w.HMODULE * 1024)()
        needed = w.DWORD()
        if not modules(process, handles, ctypes.sizeof(handles), ctypes.byref(needed), 3):
            raise ctypes.WinError(ctypes.get_last_error())
        if needed.value > ctypes.sizeof(handles):
            raise ValueError("Module list exceeds bounded inspection capacity")
        info = None
        for handle in handles[:needed.value // ctypes.sizeof(w.HMODULE)]:
            name = ctypes.create_unicode_buffer(32768)
            if module_name(process, handle, name, len(name)) and name.value.casefold() == path.casefold():
                info = ModuleInfo()
                if not module_info(process, handle, ctypes.byref(info), ctypes.sizeof(info)):
                    raise ctypes.WinError(ctypes.get_last_error())
                break
        if info is None:
            raise ValueError("Main executable module was not found")
        pe = inspect(path)
        patterns = [("crypto", name, value) for name, value in CRYPTO_ANCHORS.items()]
        patterns += [("api_string", name, name.encode("ascii") + b"\0") for name in API_NAMES]
        candidates, regions, total = [], [], 0
        for section in pe["sections"]:
            # Image metadata AND actual page protection must both be read-only.
            if section["flags"] & 0x80000000 or section["name"] in (".rsrc", ".reloc"):
                continue
            if section["virtual_size"] > 8 * 1024 * 1024:
                raise ValueError("Section exceeds bounded inspection capacity")
            start = info.base + section["rva"]
            end = start + section["virtual_size"]
            if start < info.base or end > info.base + info.size:
                raise ValueError("Section does not fit the loaded image")
            address = start
            while address < end:
                region = Region()
                if not query(process, address, ctypes.byref(region), ctypes.sizeof(region)):
                    raise ctypes.WinError(ctypes.get_last_error())
                limit = min(end, region.base + region.size)
                if limit <= address:
                    raise ValueError("Invalid memory region")
                record = {"section": section["name"], "va": hex(address), "size": limit - address,
                          "protection": hex(region.protection), "read": False,
                          "executable": bool(section["flags"] & 0x20000000)}
                if readable_code_or_constant(region.state, region.protection):
                    total += limit - address
                    if total > 16 * 1024 * 1024:
                        raise ValueError("Image exceeds bounded inspection capacity")
                    content = ctypes.create_string_buffer(limit - address)
                    copied = ctypes.c_size_t()
                    if read(process, address, content, len(content), ctypes.byref(copied)):
                        record["read"] = True
                        data = content.raw[:copied.value]
                        if region_consumer is not None:
                            region_consumer({**record, "machine": pe["machine"], "image_base": info.base}, data)
                        for kind, name, pattern in patterns:
                            offset, count = 0, 0
                            while count < 64:
                                offset = data.find(pattern, offset)
                                if offset < 0:
                                    break
                                candidates.append({"kind": kind, "name": name, "section": section["name"],
                                                   "va": hex(address + offset),
                                                   "rva": hex(address + offset - info.base)})
                                offset += 1
                                count += 1
                    else:
                        record["error"] = ctypes.get_last_error()
                regions.append(record)
                address = limit
        return {"mode": "read-only code/constants", "pid": pid, "path": path,
                "image_base": hex(info.base), "regions": regions, "candidates": candidates,
                "interpretation": "Candidate constants/API strings, not established crypto functions or session keys"}
    finally:
        close(process)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pid", type=int, required=True)
    args = parser.parse_args()
    try:
        report = scan_loaded(args.pid)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print(json.dumps(report, ensure_ascii=True, indent=2))
