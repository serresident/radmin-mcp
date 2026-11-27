"""Parser for Radmin 3 binary address book (.rpb) files."""

import os
import struct
from pathlib import Path
from typing import Any, Dict, List, Optional

RECORD_SIZE = 6138
HEADER_SIZE = 25
PAGE_INDEX_SIZE = 128

_CURRENT_DIR = Path(__file__).resolve().parent
DEFAULT_RPB_PATHS = [
    *( [Path(os.environ["RADMIN_RPB_PATH"])] if os.getenv("RADMIN_RPB_PATH") else [] ),
    _CURRENT_DIR.parent.parent / "addressbook.rpb",
    Path(os.path.expandvars(r"%APPDATA%\Radmin\radmin.rpb")),
]


def _read_utf16(data: bytes, offset: int, max_size: int) -> str:
    raw = data[offset : offset + max_size]
    try:
        return raw.decode("utf-16le").split("\x00", 1)[0]
    except UnicodeDecodeError:
        return ""


def _read_utf16_any(data: bytes, offsets: List[int], max_size: int) -> str:
    for offset in offsets:
        val = _read_utf16(data, offset, max_size)
        if val:
            return val
    return ""


def resolve_rpb_path(rpb_path: str = "") -> Path:
    if rpb_path:
        path = Path(rpb_path)
        if not path.is_file():
            raise FileNotFoundError(f"Address book file not found: {rpb_path}")
        return path
    for candidate in DEFAULT_RPB_PATHS:
        if candidate.is_file():
            return candidate
    raise FileNotFoundError("No Radmin .rpb address book found in default locations")


def parse_rpb(rpb_path: str = "") -> List[Dict[str, Any]]:
    """Parses a Radmin .rpb file and resolves hierarchical group paths."""
    path = resolve_rpb_path(rpb_path)
    data = path.read_bytes()
    if len(data) < HEADER_SIZE:
        return []

    offset = HEADER_SIZE
    raw_entries: List[Dict[str, Any]] = []

    while offset < len(data):
        page_index = data[offset : offset + PAGE_INDEX_SIZE]
        offset += PAGE_INDEX_SIZE
        for i in range(PAGE_INDEX_SIZE):
            if offset + RECORD_SIZE > len(data):
                break
            seg = data[offset : offset + RECORD_SIZE]
            offset += RECORD_SIZE
            if i < len(page_index) and page_index[i] == 1:
                raw_entries.append({
                    "id": struct.unpack_from("<I", seg, 6112)[0],
                    "parent_id": struct.unpack_from("<I", seg, 6120)[0],
                    "is_group": seg[6124] == 1,
                    "name": _read_utf16(seg, 5104, 200),
                    "host": _read_utf16(seg, 4904, 200),
                    "port": struct.unpack_from("<I", seg, 5304)[0],
                    "username": _read_utf16(seg, 5308, 200)
                    or _read_utf16_any(seg, [5320, 5340, 5360, 5380, 5400], 200),
                    "domain": _read_utf16(seg, 5508, 200),
                    "auth_type": "Radmin" if struct.unpack_from("<I", seg, 6108)[0] == 0 else "Windows",
                })

    by_id = {e["id"]: e for e in raw_entries}

    def build_group_path(parent_id: int) -> str:
        parts: List[str] = []
        seen = set()
        curr = parent_id
        while curr and curr in by_id and curr not in seen:
            seen.add(curr)
            node = by_id[curr]
            if node["name"]:
                parts.append(node["name"])
            curr = node["parent_id"]
        parts.reverse()
        return " / ".join(parts)

    for entry in raw_entries:
        entry["group_path"] = build_group_path(entry["parent_id"])

    return raw_entries


def find_host_username(host: str, port: int = 4899) -> Optional[str]:
    """Finds the configured username for host:port across available .rpb files."""
    target_host = host.strip().casefold()
    for candidate in DEFAULT_RPB_PATHS:
        if not candidate.is_file():
            continue
        for entry in parse_rpb(str(candidate)):
            if (
                not entry["is_group"]
                and entry["host"].strip().casefold() == target_host
                and entry["port"] == port
                and entry["username"]
            ):
                return entry["username"]
    return None
