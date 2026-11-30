# radmin-mcp

Pure-Python headless **Radmin 3** client engine and **Model Context Protocol (MCP)** server.
Operates directly over Radmin 3's encrypted wire protocol (SRP-6a + AES-256-CBC + DEFLATE RPC / Mode 2 Telnet) without requiring `Radmin.exe`, GUI automation, or memory hooks.

## Features

- **Remote Command Execution (`radmin_exec`)**: Pure-Python Telnet (Mode 2) engine over `RecordChannel` with CP866 decoding and shell prompt synchronization.
- **File Transfer (`radmin_fs_*`)**: Pure-Python DEFLATE RPC (Mode 4) supporting drive/directory listing, chunked upload/download, deletion, and directory creation.
- **Address Book (`radmin_addressbook_list`)**: Binary `.rpb` parser with folder hierarchy (`group_path`), search filtering, and automatic username resolution.
- **On-Demand GUI (`radmin_viewer_window`)**: Optional launcher to pop up native `Radmin.exe` when visual control is needed.

## MCP Tools

| Tool | Description |
|---|---|
| `radmin_exec` | Execute a command in remote `cmd.exe` and return stdout |
| `radmin_fs_list` | List drives or directory contents |
| `radmin_fs_read` | Download a remote file (UTF-8 text or Base64) |
| `radmin_fs_write` | Upload/write a file to the remote host |
| `radmin_fs_delete` | Delete a remote file |
| `radmin_fs_mkdir` | Create a remote directory |
| `radmin_addressbook_list` | List/search hosts from `.rpb` address book |
| `radmin_viewer_window` | Launch native Radmin Viewer GUI on demand |

`radmin_exec` returns `exit_code: 0` on zero exit. A confirmed nonzero exit is returned as `status: command_failed` with `exit_code: null`; the exact nonzero value is not available. A timeout or lost connection is an unknown outcome, not a confirmed failure or a reason to retry automatically.

## Setup

```bash
pip install -r requirements.txt
```

For the optional Windows desktop editor, install PyQt6 and run:

```bash
pip install PyQt6
python radmin_desktop.py
```

### Credentials Configuration

On Windows, the address-book editor stores credentials in the current user's Windows Credential Manager. Run `radmin_desktop.py`, select a host, and use **Задать пароль** or double-click its password column.

The **Импорт паролей JSON** button explicitly imports the old editor's password-only JSON format. It does not overwrite existing Credential Manager records or delete the original JSON or backup files; those files remain plaintext and must be handled separately. Values are treated as complete passwords, including any colons. Legacy MCP JSON entries containing `username:password` are ambiguous and should instead be entered individually.

MCP also accepts per-host environment variables: `RADMIN_USER_<IP_WITH_UNDERSCORES>` and `RADMIN_PASS_<IP_WITH_UNDERSCORES>`. Environment passwords are always treated as complete passwords. Legacy plaintext JSON is disabled by default; for temporary compatibility only, set `RADMIN_ALLOW_LEGACY_CREDENTIALS=1` and optionally `RADMIN_CREDENTIALS_FILE`. Legacy values containing `:` are interpreted as `username:password` in that mode.
If a `.rpb` address book is available (`RADMIN_RPB_PATH` or `%APPDATA%\Radmin\radmin.rpb`), usernames are automatically resolved from it.

### Mass Commands

In the address-book editor, select hosts or folders and click **Массовая команда**. Review the exact single-line CP866 command and the complete target list before confirming. The report shows a status for each host and can be exported to CSV, without command output or credentials. A completed command is classified as exit code zero or nonzero; the exact nonzero value is not reported. Cancel stops scheduling pending hosts, not commands already running. Timeouts and connection failures after a command was sent mean the outcome is unknown; commands are never retried automatically. Only Radmin authentication is supported by the headless engine. Validate on an isolated test host before production use; commands requiring interactive input are not supported.

Saving `.rpb` is atomic, but the editor rebuilds the file and may discard settings it does not understand. Save a separate copy and verify it in Radmin Viewer.

### MCP Client Configuration (`mcp_config.json`)

```json
{
  "mcpServers": {
    "radmin": {
      "command": "python",
      "args": ["/path/to/radmin_mcp_server.py"]
    }
  }
}
```

## CLI Usage

```bash
python radmin_file_engine.py --host 192.168.1.100 --user admin --password secret list "C:\\"
```

Command-line arguments can be visible in process listings or shell history; avoid passing real passwords this way.

## Tests

After installing PyQt6, run `python -B -m unittest discover -p "test_radmin_*.py"` and `python -B -m unittest test_rpb_save` from this directory. Do not use unrestricted `unittest discover` if you have local live-test scripts: they can execute real Radmin actions at import time.
