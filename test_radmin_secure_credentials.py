"""Isolated tests: all Credential Manager operations are simulated in memory."""

import ctypes
import os
import unittest
import uuid
from unittest import mock

import radmin_secure_credentials as secure


class FakeCredentialAPI:
    def __init__(self):
        self.records = {}
        self.last_error = 0
        self.write_error = 0
        self.read_error = 0
        self.delete_error = 0
        self.free_count = 0
        self.read_record = None
        self.read_buffer = None

    def CredWriteW(self, record_ptr, flags):
        if self.write_error:
            self.last_error = self.write_error
            return 0
        record = ctypes.cast(record_ptr, ctypes.POINTER(secure._CREDENTIALW)).contents
        assert flags == 0 and record.Type == secure._CRED_TYPE_GENERIC
        assert record.Persist == secure._CRED_PERSIST_LOCAL_MACHINE
        self.records[record.TargetName] = ctypes.string_at(record.CredentialBlob, record.CredentialBlobSize)
        return 1

    def CredReadW(self, target, kind, flags, result):
        assert kind == secure._CRED_TYPE_GENERIC and flags == 0
        if self.read_error or target not in self.records:
            self.last_error = self.read_error or secure._ERROR_NOT_FOUND
            return 0
        blob = self.records[target]
        self.read_buffer = (ctypes.c_ubyte * max(len(blob), 1))()
        if blob:
            ctypes.memmove(self.read_buffer, blob, len(blob))
        self.read_record = secure._CREDENTIALW()
        self.read_record.CredentialBlobSize = len(blob)
        self.read_record.CredentialBlob = ctypes.cast(self.read_buffer, ctypes.POINTER(ctypes.c_ubyte))
        ctypes.cast(result, ctypes.POINTER(ctypes.POINTER(secure._CREDENTIALW)))[0] = ctypes.pointer(self.read_record)
        return 1

    def CredDeleteW(self, target, kind, flags):
        assert kind == secure._CRED_TYPE_GENERIC and flags == 0
        if self.delete_error or target not in self.records:
            self.last_error = self.delete_error or secure._ERROR_NOT_FOUND
            return 0
        del self.records[target]
        return 1

    def CredFree(self, record):
        assert bool(record)
        self.free_count += 1


@unittest.skipUnless(os.name == "nt" and os.getenv("RADMIN_TEST_WINDOWS_CREDENTIALS") == "1", "live Credential Manager test is opt-in")
class LiveCredentialStoreTests(unittest.TestCase):
    def test_temporary_record_round_trip(self):
        store = secure.CredentialStore()
        host = f"test-{uuid.uuid4().hex}.invalid"
        self.assertIsNone(store.get(host, 4899))
        try:
            store.set(host, 4899, "test-user", "synthetic:password")
            self.assertEqual(store.get(host, 4899), secure.Credential("test-user", "synthetic:password"))
        finally:
            store.delete(host, 4899)
        self.assertIsNone(store.get(host, 4899))


class CredentialStoreTests(unittest.TestCase):
    def setUp(self):
        self.api = FakeCredentialAPI()
        loader = mock.patch.object(secure, "_load_api", return_value=self.api)
        last_error = mock.patch.object(secure.ctypes, "get_last_error", lambda: self.api.last_error, create=True)
        loader.start()
        last_error.start()
        self.addCleanup(loader.stop)
        self.addCleanup(last_error.stop)
        self.store = secure.CredentialStore()

    def test_round_trip_unicode_colons_and_newlines(self):
        self.store.set(" Host.Example ", "4899", "user:name", "p:a:ss\nпароль")
        self.assertEqual(self.store.get("host.example", 4899), secure.Credential("user:name", "p:a:ss\nпароль"))
        self.assertEqual(self.api.free_count, 1)
        self.assertNotIn("p:a:ss", repr(self.store.get("host.example", 4899)))

    def test_empty_strings_and_embedded_nul(self):
        self.store.set("host", 1, "", "")
        self.assertEqual(self.store.get("host", 1), secure.Credential("", ""))
        self.store.set("host", 1, "u\x00x", "p\x00x")
        self.assertEqual(self.store.get("host", 1), secure.Credential("u\x00x", "p\x00x"))

    def test_replace_and_isolation(self):
        self.store.set("HOST", 4899, "first", "old")
        self.store.set("host", "04899", "second", "new")
        self.store.set("host", 4900, "other", "other")
        self.store.set("other", 4899, "different", "different")
        self.assertEqual(self.store.get("host", 4899), secure.Credential("second", "new"))
        self.assertEqual(self.store.get("host", 4900), secure.Credential("other", "other"))
        self.assertEqual(self.store.get("other", 4899), secure.Credential("different", "different"))
        self.assertEqual(len(self.api.records), 3)

    def test_target_hides_host(self):
        self.store.set("host.example", 4899, "name", "secret")
        self.assertNotIn("host.example", next(iter(self.api.records)))

    def test_missing_and_delete(self):
        self.assertIsNone(self.store.get("host", 4899))
        self.assertFalse(self.store.delete("host", 4899))
        self.store.set("host", 4899, "name", "secret")
        self.assertTrue(self.store.delete("host", 4899))
        self.assertIsNone(self.store.get("host", 4899))
        self.assertFalse(self.store.delete("host", 4899))

    def test_invalid_host_and_port(self):
        for host in ("", " ", "bad\x00host", None, 123):
            with self.subTest(host=host), self.assertRaises(ValueError):
                self.store.get(host, 4899)
        for port in (True, None, 0, 65536, -1, "", " 4899", "4.0", "４８９９", 1.0):
            with self.subTest(port=port), self.assertRaises(ValueError):
                self.store.get("host", port)

    def test_invalid_credentials_and_blob_limit(self):
        with self.assertRaises(TypeError):
            self.store.set("host", 4899, None, "p")
        with self.assertRaises(TypeError):
            self.store.set("host", 4899, "u", 123)
        with self.assertRaises(ValueError):
            self.store.set("host", 4899, "u", "\ud800")
        with self.assertRaisesRegex(ValueError, "2560"):
            self.store.set("host", 4899, "u", "x" * 2561)
        self.assertEqual(self.api.records, {})

    def test_max_blob_boundary(self):
        overhead = len(b'{"version":1,"username":"u","password":""}')
        self.store.set("host", 4899, "u", "x" * (2560 - overhead))
        self.assertEqual(len(next(iter(self.api.records.values()))), 2560)
        with self.assertRaises(ValueError):
            self.store.set("host", 4899, "u", "x" * (2561 - overhead))

    def test_windows_errors_are_explicit_and_do_not_include_secrets(self):
        self.api.write_error = 5
        with self.assertRaisesRegex(secure.CredentialStoreError, "write failed.*5") as error:
            self.store.set("host", 4899, "username", "password")
        self.assertNotIn("password", str(error.exception))
        self.api.read_error = 1312
        with self.assertRaisesRegex(secure.CredentialStoreError, "read failed.*1312"):
            self.store.get("host", 4899)
        self.api.delete_error = 5
        with self.assertRaisesRegex(secure.CredentialStoreError, "delete failed.*5"):
            self.store.delete("host", 4899)

    def test_invalid_records_are_rejected_and_freed(self):
        target = secure._target("host", 4899)
        for blob in (b"", b"not json", b"\xff", b"[]", b"{}",
                     b'{"version":true,"username":"u","password":"p"}',
                     b'{"version":2,"username":"u","password":"p"}',
                     b'{"version":1,"username":"u","password":null}',
                     b"x" * 2561):
            with self.subTest(blob=blob[:30]):
                self.api.records[target] = blob
                before = self.api.free_count
                with self.assertRaises(secure.CredentialStoreError):
                    self.store.get("host", 4899)
                self.assertEqual(self.api.free_count, before + 1)


class PlatformTests(unittest.TestCase):
    def test_non_windows_fails_explicitly_without_fallback(self):
        with mock.patch.object(secure.os, "name", "posix"):
            with self.assertRaisesRegex(secure.CredentialStoreError, "requires Windows"):
                secure.CredentialStore()

    def test_api_is_loaded_with_thread_local_error_tracking(self):
        api = mock.Mock()
        with mock.patch.object(secure.os, "name", "nt"), mock.patch.object(
                secure.ctypes, "WinDLL", return_value=api, create=True) as loader:
            self.assertIs(secure._load_api(), api)
        loader.assert_called_once_with("advapi32", use_last_error=True)
        self.assertEqual(api.CredWriteW.restype, secure.wintypes.BOOL)
        self.assertEqual(len(api.CredReadW.argtypes), 4)
        self.assertEqual(len(api.CredDeleteW.argtypes), 3)
        self.assertIsNone(api.CredFree.restype)

    def test_missing_native_library_has_explicit_error(self):
        with mock.patch.object(secure.os, "name", "nt"), mock.patch.object(
                secure.ctypes, "WinDLL", side_effect=OSError("native error"), create=True):
            with self.assertRaisesRegex(secure.CredentialStoreError, "Cannot load"):
                secure.CredentialStore()

    @unittest.skipUnless(secure.os.name == "nt", "requires Windows")
    def test_real_windows_library_loads_without_accessing_credentials(self):
        self.assertIsNotNone(secure.CredentialStore()._api)


if __name__ == "__main__":
    unittest.main()
