"""Read-only PE inspection for Radmin integration research (standard library only)."""

import argparse
import json
import re
import struct
from pathlib import Path


def parse_accelerators(payload):
    result = []
    for offset in range(0, len(payload) - 7, 8):
        flags, key, command, _ = struct.unpack_from("<HHHH", payload, offset)
        result.append({"flags": flags, "virtual_key": bool(flags & 1),
                       "shift": bool(flags & 4), "control": bool(flags & 8),
                       "alt": bool(flags & 16), "key": key, "command": command})
        if flags & 128:
            break
    return result


def parse_menu(payload):
    """Parse standard RT_MENU templates (extended templates are marked explicitly)."""
    version, extra = struct.unpack_from("<HH", payload)
    if version != 0:
        return {"version": version, "unsupported": True}
    offset = 4 + extra

    def level():
        nonlocal offset
        items = []
        while offset < len(payload):
            flags = struct.unpack_from("<H", payload, offset)[0]
            offset += 2
            command = None
            if not flags & 16:
                command = struct.unpack_from("<H", payload, offset)[0]
                offset += 2
            start = offset
            while struct.unpack_from("<H", payload, offset)[0]:
                offset += 2
            text = payload[start:offset].decode("utf-16le")
            offset += 2
            item = {"text": text, "command": command, "flags": flags}
            if flags & 16:
                item["children"] = level()
            items.append(item)
            if flags & 128:
                break
        return items

    return {"version": version, "items": level()}


def inspect(path):
    data = Path(path).read_bytes()
    if data[:2] != b"MZ":
        raise ValueError("Not a Windows executable")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("Invalid PE signature")
    machine, count = struct.unpack_from("<HH", data, pe + 4)
    optional_size = struct.unpack_from("<H", data, pe + 20)[0]
    optional = pe + 24
    magic = struct.unpack_from("<H", data, optional)[0]
    directory = optional + (96 if magic == 0x10B else 112)
    sections = []
    section_details = []
    for i in range(count):
        offset = optional + optional_size + i * 40
        size, rva, raw_size, raw = struct.unpack_from("<IIII", data, offset + 8)
        sections.append((rva, max(size, raw_size), raw))
        section_details.append({"name": data[offset:offset + 8].rstrip(b"\0").decode("ascii", errors="replace"),
                                "rva": rva, "virtual_size": size, "raw_size": raw_size,
                                "raw_offset": raw, "flags": struct.unpack_from("<I", data, offset + 36)[0]})

    def file_offset(rva):
        for start, size, raw in sections:
            if start <= rva < start + size:
                return raw + rva - start
        raise ValueError(f"Unmapped RVA: {rva:x}")

    def cstring(offset):
        return data[offset:data.index(b"\0", offset)].decode("ascii", errors="replace")

    imports = {}
    import_rva = struct.unpack_from("<I", data, directory + 8)[0]
    if import_rva:
        offset = file_offset(import_rva)
        while any(data[offset:offset + 20]):
            lookup, _, _, name, address = struct.unpack_from("<IIIII", data, offset)
            dll = cstring(file_offset(name))
            thunk = file_offset(lookup or address)
            width = 4 if magic == 0x10B else 8
            names = []
            while True:
                value = int.from_bytes(data[thunk:thunk + width], "little")
                if not value:
                    break
                names.append(f"ordinal:{value & 0xFFFF}" if value >> (width * 8 - 1)
                             else cstring(file_offset(value) + 2))
                thunk += width
            imports[dll] = names
            offset += 20

    resources = []
    resource_rva = struct.unpack_from("<I", data, directory + 16)[0]
    if resource_rva:
        base = file_offset(resource_rva)

        def walk(relative, keys):
            header = base + relative
            named, ids = struct.unpack_from("<HH", data, header + 12)
            for i in range(named + ids):
                name, target = struct.unpack_from("<II", data, header + 16 + i * 8)
                if name & 0x80000000:
                    pos = base + (name & 0x7FFFFFFF)
                    length = struct.unpack_from("<H", data, pos)[0]
                    name = data[pos + 2:pos + 2 + length * 2].decode("utf-16le")
                branch = keys + [name]
                if target & 0x80000000:
                    walk(target & 0x7FFFFFFF, branch)
                else:
                    rva, size = struct.unpack_from("<II", data, base + target)
                    start = file_offset(rva)
                    payload = data[start:start + size]
                    if branch[0] == 6:
                        pos = 0
                        for index in range(16):
                            length = struct.unpack_from("<H", payload, pos)[0]
                            pos += 2
                            text = payload[pos:pos + length * 2].decode("utf-16le")
                            pos += length * 2
                            if text and re.search(r"file|copy|transfer|local|remote|path|коп|файл|передач|путь", text, re.I):
                                resources.append({"string_id": (branch[1] - 1) * 16 + index,
                                                  "language": branch[2], "text": text})
                    elif branch[0] == 5:
                        texts = re.findall(rb"(?:[\x20-\x7e]\x00){3,}", payload)
                        resources.append({"dialog_id": branch[1], "language": branch[2],
                                          "texts": [s.decode("utf-16le") for s in texts]})
                    elif branch[0] == 9:
                        resources.append({"accelerator_id": branch[1], "language": branch[2],
                                          "entries": parse_accelerators(payload)})
                    elif branch[0] == 4:
                        resources.append({"menu_id": branch[1], "language": branch[2],
                                          "menu": parse_menu(payload)})
                    elif branch[0] == 241:
                        version, width, height, count = struct.unpack_from("<HHHH", payload)
                        resources.append({"toolbar_id": branch[1], "language": branch[2],
                                          "version": version, "width": width, "height": height,
                                          "commands": list(struct.unpack_from(f"<{count}H", payload, 8))})

        walk(0, [])

    switches = set()
    for encoding in ("ascii", "utf-16le"):
        text = data.decode(encoding, errors="ignore")
        for line in re.findall(r"[\x20-\x7e]{5,}", text):
            if re.search(r"/(connect|through|file|pbpath|pbid|send|copy)", line, re.I):
                switches.add(line)
    return {"path": str(Path(path).resolve()), "machine": hex(machine),
            "image_base": struct.unpack_from("<I" if magic == 0x10B else "<Q", data,
                                             optional + (28 if magic == 0x10B else 24))[0],
            "entry_rva": struct.unpack_from("<I", data, optional + 16)[0],
            "sections": section_details,
            "command_line_strings": sorted(switches), "imports": imports,
            "resources": resources}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", nargs="?", default=r"C:\Program Files (x86)\Radmin Viewer 3\Radmin.exe")
    args = parser.parse_args()
    print(json.dumps(inspect(args.path), ensure_ascii=True, indent=2))
