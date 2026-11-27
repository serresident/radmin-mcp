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

## Setup

```bash
pip install -r requirements.txt
```

### Credentials Configuration

Create `radmin_credentials.json` (see `radmin_credentials.example.json`) or set `RADMIN_CREDENTIALS_FILE`:

```json
{
  "192.168.1.100|4899": "admin:secret"
}
```

Or per-host environment variables: `RADMIN_USER_<IP_WITH_UNDERSCORES>` and `RADMIN_PASS_<IP_WITH_UNDERSCORES>`.
If a `.rpb` address book is available (`RADMIN_RPB_PATH` or `%APPDATA%\Radmin\radmin.rpb`), usernames are automatically resolved from it.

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
