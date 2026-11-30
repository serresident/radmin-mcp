"""Radmin credentials in the current Windows user's Credential Manager.

No legacy files are read, written, or removed by this module. Records are
identified by a normalized host and port; they contain both username and
password and are not compatible with the old password-only JSON format.
"""

import ctypes
from ctypes import wintypes
from dataclasses import dataclass, field
import hashlib
import json
import os


_CRED_TYPE_GENERIC = 1
_CRED_PERSIST_LOCAL_MACHINE = 2
_ERROR_NOT_FOUND = 1168
_MAX_BLOB_SIZE = 2560
_TARGET_PREFIX = "Radmin/credentials/v1/"


class CredentialStoreError(RuntimeError):
    """Credential Manager is unavailable, failed, or returned invalid data."""


@dataclass(frozen=True)
class Credential:
    username: str
    password: str = field(repr=False)


class _CREDENTIALW(ctypes.Structure):
    _fields_ = [
        ("Flags", wintypes.DWORD),
        ("Type", wintypes.DWORD),
        ("TargetName", wintypes.LPWSTR),
        ("Comment", wintypes.LPWSTR),
        ("LastWritten", wintypes.FILETIME),
        ("CredentialBlobSize", wintypes.DWORD),
        ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
        ("Persist", wintypes.DWORD),
        ("AttributeCount", wintypes.DWORD),
        ("Attributes", ctypes.c_void_p),
        ("TargetAlias", wintypes.LPWSTR),
        ("UserName", wintypes.LPWSTR),
    ]


def _load_api():
    if os.name != "nt":
        raise CredentialStoreError("Windows Credential Manager requires Windows")
    try:
        api = ctypes.WinDLL("advapi32", use_last_error=True)
    except OSError:
        raise CredentialStoreError("Cannot load Windows Credential Manager") from None
    api.CredWriteW.argtypes = [ctypes.POINTER(_CREDENTIALW), wintypes.DWORD]
    api.CredWriteW.restype = wintypes.BOOL
    api.CredReadW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                              ctypes.POINTER(ctypes.POINTER(_CREDENTIALW))]
    api.CredReadW.restype = wintypes.BOOL
    api.CredDeleteW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
    api.CredDeleteW.restype = wintypes.BOOL
    api.CredFree.argtypes = [ctypes.c_void_p]
    api.CredFree.restype = None
    return api


def _target(host, port):
    if not isinstance(host, str) or not host.strip() or "\x00" in host:
        raise ValueError("host must be a nonempty string without NUL")
    if isinstance(port, bool) or not isinstance(port, (int, str)):
        raise ValueError("port must be an integer between 1 and 65535")
    if isinstance(port, str) and (not port.isascii() or not port.isdecimal()):
        raise ValueError("port must be an integer between 1 and 65535")
    try:
        port = int(port)
    except ValueError:
        raise ValueError("port must be an integer between 1 and 65535") from None
    if not 1 <= port <= 65535:
        raise ValueError("port must be an integer between 1 and 65535")
    try:
        identity = json.dumps([host.strip().lower(), port], ensure_ascii=True,
                              separators=(",", ":")).encode("ascii")
    except (UnicodeError, ValueError):
        raise ValueError("Invalid host") from None
    return _TARGET_PREFIX + hashlib.sha256(identity).hexdigest()


def _failure(operation):
    code = ctypes.get_last_error()
    raise CredentialStoreError(f"Credential Manager {operation} failed (Windows error {code})")


class CredentialStore:
    """Persistent, per-Windows-user store; never falls back to plaintext.

    get(host, port) returns Credential or None. delete(host, port) returns
    True if deleted, False if absent. set(host, port, username, password)
    creates or replaces one record. Windows errors raise CredentialStoreError.
    Host names are stripped and lowercased; ports may be integers or decimal
    strings. Empty usernames and passwords are supported without special cases.
    """

    def __init__(self):
        self._api = _load_api()

    def set(self, host, port, username, password):
        target = _target(host, port)
        if not isinstance(username, str) or not isinstance(password, str):
            raise TypeError("username and password must be strings")
        try:
            blob = json.dumps({"version": 1, "username": username, "password": password},
                              ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        except UnicodeError:
            raise ValueError("username or password contains invalid Unicode") from None
        if len(blob) > _MAX_BLOB_SIZE:
            raise ValueError("Credential record exceeds the 2560-byte Windows limit")
        buffer = (ctypes.c_ubyte * len(blob)).from_buffer_copy(blob)
        record = _CREDENTIALW()
        record.Type = _CRED_TYPE_GENERIC
        record.TargetName = target
        record.CredentialBlobSize = len(blob)
        record.CredentialBlob = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte))
        record.Persist = _CRED_PERSIST_LOCAL_MACHINE
        if not self._api.CredWriteW(ctypes.byref(record), 0):
            _failure("write")

    def get(self, host, port):
        target = _target(host, port)
        record = ctypes.POINTER(_CREDENTIALW)()
        if not self._api.CredReadW(target, _CRED_TYPE_GENERIC, 0, ctypes.byref(record)):
            if ctypes.get_last_error() == _ERROR_NOT_FOUND:
                return None
            _failure("read")
        try:
            if not record or not record.contents.CredentialBlob or not 0 < record.contents.CredentialBlobSize <= _MAX_BLOB_SIZE:
                raise CredentialStoreError("Invalid credential record")
            blob = ctypes.string_at(record.contents.CredentialBlob, record.contents.CredentialBlobSize)
            try:
                data = json.loads(blob.decode("utf-8"))
            except (UnicodeError, ValueError):
                raise CredentialStoreError("Invalid credential record") from None
            if (not isinstance(data, dict) or type(data.get("version")) is not int
                    or data["version"] != 1 or not isinstance(data.get("username"), str)
                    or not isinstance(data.get("password"), str)):
                raise CredentialStoreError("Invalid or unsupported credential record")
            return Credential(data["username"], data["password"])
        finally:
            if record:
                self._api.CredFree(record)

    def delete(self, host, port):
        target = _target(host, port)
        if self._api.CredDeleteW(target, _CRED_TYPE_GENERIC, 0):
            return True
        if ctypes.get_last_error() == _ERROR_NOT_FOUND:
            return False
        _failure("delete")
