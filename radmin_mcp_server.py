"""Radmin 3 Model Context Protocol (MCP) Server.

Exposes clean-room native Radmin 3 headless file transfer and management tools
to AI agents and client environments without requiring Radmin.exe or a GUI.
"""

import base64
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from mcp.server.fastmcp import FastMCP

# Ensure local modules are importable
CURRENT_DIR = Path(__file__).resolve().parent
if str(CURRENT_DIR) not in sys.path:
    sys.path.insert(0, str(CURRENT_DIR))

from radmin_addressbook import find_host_username, parse_rpb, resolve_rpb_path
from radmin_file_engine import RadminFileEngine
from radmin_telnet_engine import RadminTelnetEngine
from radmin_secure_credentials import CredentialStore

CREDENTIALS_FILE = Path(
    os.getenv("RADMIN_CREDENTIALS_FILE")
    or (CURRENT_DIR / "radmin_credentials.json")
)

# Retained for compatibility with older callers; new commands use one-shot sessions.
_telnet_sessions: Dict[str, RadminTelnetEngine] = {}


def get_telnet_session(host: str, port: int = 4899) -> RadminTelnetEngine:
    username, password = get_credentials_for_host(host, port)
    engine = RadminTelnetEngine(host, port)
    engine.connect(host, port, username, password)
    return engine


def load_credentials() -> Dict[str, str]:
    # Plaintext JSON is a legacy compatibility path, enabled only explicitly.
    if os.getenv("RADMIN_ALLOW_LEGACY_CREDENTIALS") != "1":
        return {}
    if CREDENTIALS_FILE.is_file():
        try:
            with open(CREDENTIALS_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {}


def get_credentials_for_host(host: str, port: int = 4899) -> tuple[str, str]:
    env_user = os.getenv(f"RADMIN_USER_{host.replace('.', '_')}")
    password = os.getenv(f"RADMIN_PASS_{host.replace('.', '_')}")
    username = env_user
    if not password and os.name == "nt":
        credential = CredentialStore().get(host, port)
        if credential:
            username, password = env_user or credential.username, credential.password
    if not password:
        raw = load_credentials().get(f"{host}|{port}")
        if raw and ":" in raw:
            username, password = raw.split(":", 1)
        else:
            password = raw
    username = username or find_host_username(host, port) or "Administrator"

    if not password:
        raise ValueError(f"No credentials configured for Radmin target {host}:{port}")
    return username, password


# Initialize FastMCP Server
mcp = FastMCP("radmin-mcp")


@mcp.tool()
def radmin_fs_list(host: str, remote_path: str = "", port: int = 4899) -> List[Dict[str, Any]]:
    """Lists files and directories on the remote Radmin target.

    Args:
        host: IP address or hostname of the target machine (e.g. '192.168.1.100').
        remote_path: Directory path to list (e.g. 'C:\\', 'C:\\Windows', or '' for drive letters).
        port: Radmin port (default 4899).
    """
    username, password = get_credentials_for_host(host, port)
    with RadminFileEngine(host, port) as engine:
        engine.connect_and_auth(username, password)
        items = engine.list_dir(remote_path)
        return [
            {
                "name": item.name,
                "is_dir": item.is_dir,
                "size_bytes": item.size,
                "attributes": item.attributes,
                "modify_time": item.modify_time,
                "create_time": item.create_time,
            }
            for item in items
        ]


@mcp.tool()
def radmin_fs_read(
    host: str, remote_path: str, port: int = 4899, as_text: bool = True
) -> Dict[str, Any]:
    """Downloads and reads a file from the remote Radmin target.

    Args:
        host: IP address or hostname of the target machine.
        remote_path: Full remote file path (e.g. 'C:\\runtime.ini').
        port: Radmin port (default 4899).
        as_text: If True, attempts UTF-8 text decoding. Otherwise returns Base64.
    """
    username, password = get_credentials_for_host(host, port)
    with RadminFileEngine(host, port) as engine:
        engine.connect_and_auth(username, password)
        data = engine.read_file(remote_path)

        if as_text:
            try:
                text_content = data.decode("utf-8")
                return {
                    "path": remote_path,
                    "size_bytes": len(data),
                    "encoding": "utf-8",
                    "content": text_content,
                }
            except UnicodeDecodeError:
                pass

        return {
            "path": remote_path,
            "size_bytes": len(data),
            "encoding": "base64",
            "content_base64": base64.b64encode(data).decode("ascii"),
        }


@mcp.tool()
def radmin_fs_write(
    host: str,
    remote_path: str,
    content: str,
    is_base64: bool = False,
    port: int = 4899,
) -> Dict[str, Any]:
    """Uploads and writes a file to the remote Radmin target.

    Args:
        host: IP address or hostname of the target machine.
        remote_path: Full remote destination path (e.g. 'C:\\temp\\script.bat').
        content: String content (plain UTF-8 text or Base64).
        is_base64: Set to True if content is Base64 encoded binary data.
        port: Radmin port (default 4899).
    """
    username, password = get_credentials_for_host(host, port)
    if is_base64:
        data = base64.b64decode(content)
    else:
        data = content.encode("utf-8")

    with RadminFileEngine(host, port) as engine:
        engine.connect_and_auth(username, password)
        engine.write_file(remote_path, data)
        return {
            "status": "success",
            "path": remote_path,
            "bytes_written": len(data),
        }


@mcp.tool()
def radmin_fs_delete(host: str, remote_path: str, port: int = 4899) -> Dict[str, Any]:
    """Deletes a file on the remote Radmin target.

    Args:
        host: IP address or hostname of the target machine.
        remote_path: Full remote path of the file to delete.
        port: Radmin port (default 4899).
    """
    username, password = get_credentials_for_host(host, port)
    with RadminFileEngine(host, port) as engine:
        engine.connect_and_auth(username, password)
        engine.delete_file(remote_path)
        return {"status": "success", "deleted_path": remote_path}


@mcp.tool()
def radmin_fs_mkdir(host: str, remote_path: str, port: int = 4899) -> Dict[str, Any]:
    """Creates a directory on the remote Radmin target.

    Args:
        host: IP address or hostname of the target machine.
        remote_path: Full remote path of the directory to create.
        port: Radmin port (default 4899).
    """
    username, password = get_credentials_for_host(host, port)
    with RadminFileEngine(host, port) as engine:
        engine.connect_and_auth(username, password)
        engine.create_dir(remote_path)
        return {"status": "success", "created_directory": remote_path}


@mcp.tool()
def radmin_exec(host: str, command: str, port: int = 4899, timeout: float = 15.0) -> Dict[str, Any]:
    """Executes a command on the remote machine via Radmin Telnet terminal and returns the output.

    Runs in the background headlessly without GUI popup. Output is captured directly from
    the remote cmd.exe terminal stream.

    Args:
        host: IP address or hostname of the target machine (e.g. '192.168.1.100').
        command: Shell command to execute (e.g. 'whoami', 'ipconfig /all', 'dir C:\\').
        port: Radmin port (default 4899).
        timeout: Maximum seconds to wait for command execution (default 15.0).
    """
    engine = get_telnet_session(host, port)
    try:
        output, exit_code = engine.execute_with_status(command, timeout=timeout)
    finally:
        engine.close()
    return {
        "status": "success" if exit_code == 0 else "command_failed",
        "host": host,
        "command": command,
        "output": output,
        "exit_code": exit_code,
    }


@mcp.tool()
def radmin_viewer_window(
    host: str, show: bool = True, port: int = 4899, mode: str = "control"
) -> Dict[str, Any]:
    """Launches the native Radmin Viewer interactive window on demand.

    Normal radmin_exec and radmin_fs_* tools are 100% pure Python and never launch Radmin.exe.
    Use this tool only when a human operator explicitly needs the visual GUI window.

    Args:
        host: IP address or hostname of the target machine (e.g. '192.168.1.100').
        show: True to launch the GUI viewer window.
        port: Radmin port (default 4899).
        mode: Viewer mode ('control', 'view', 'telnet', or 'file').
    """
    if not show:
        return {"status": "noop", "host": host, "message": "Headless engine does not use Radmin.exe"}

    viewer = Path(r"C:\Users\adm\Downloads\Radmin Viewer 3\Radmin.exe")
    if not viewer.is_file():
        raise FileNotFoundError(f"Radmin.exe not found at {viewer}")

    mode_flag = {
        "control": None,
        "view": "/viewonly",
        "telnet": "/telnet",
        "file": "/file",
    }.get(mode.lower())
    cmd = [str(viewer), f"/connect:{host}:{port}"]
    if mode_flag:
        cmd.append(mode_flag)

    proc = subprocess.Popen(cmd)
    return {
        "status": "launched",
        "host": host,
        "port": port,
        "mode": mode,
        "pid": proc.pid,
    }


@mcp.tool()
def radmin_addressbook_list(
    query: str = "",
    rpb_path: str = "",
    include_groups: bool = False,
) -> Dict[str, Any]:
    """Reads hosts and folder hierarchy from a Radmin .rpb address book.

    Args:
        query: Optional case-insensitive filter matched against name, host, group_path, or username.
        rpb_path: Optional explicit path to a .rpb file. Defaults to addressbook.rpb or %APPDATA%\\Radmin\\radmin.rpb.
        include_groups: If True, includes folder/group entries alongside host entries.
    """
    resolved = resolve_rpb_path(rpb_path)
    creds = load_credentials()
    entries = parse_rpb(str(resolved))
    q = query.strip().casefold()

    items: List[Dict[str, Any]] = []
    for entry in entries:
        if not include_groups and entry["is_group"]:
            continue
        if q:
            haystack = " ".join([
                entry["name"],
                entry["host"],
                entry["group_path"],
                entry["username"],
            ]).casefold()
            if q not in haystack:
                continue

        cred_key = f"{entry['host']}|{entry['port']}"
        has_password = bool(creds.get(cred_key)) if not entry["is_group"] else False
        if not entry["is_group"] and os.name == "nt" and entry["host"]:
            try:
                has_password = has_password or CredentialStore().get(entry["host"], entry["port"]) is not None
            except (ValueError, TypeError):
                pass
        items.append({
            "id": entry["id"],
            "name": entry["name"],
            "group_path": entry["group_path"],
            "is_group": entry["is_group"],
            "host": entry["host"],
            "port": entry["port"],
            "username": entry["username"],
            "domain": entry["domain"],
            "auth_type": entry["auth_type"],
            "has_password": has_password,
        })

    return {
        "rpb_path": str(resolved),
        "count": len(items),
        "entries": items,
    }


if __name__ == "__main__":
    mcp.run()
