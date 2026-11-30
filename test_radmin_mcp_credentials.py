import os
import unittest
from unittest.mock import Mock, patch

import radmin_mcp_server as server


class McpCredentialsTests(unittest.TestCase):
    def test_environment_password_with_colon_is_not_split(self):
        env = {"RADMIN_USER_pc": "user", "RADMIN_PASS_pc": "a:b"}
        with patch.dict(os.environ, env, clear=True):
            self.assertEqual(server.get_credentials_for_host("pc"), ("user", "a:b"))

    @unittest.skipUnless(os.name == "nt", "Windows Credential Manager integration")
    def test_secure_record_takes_priority_and_preserves_colon(self):
        store = Mock()
        store.get.return_value = Mock(username="user", password="a:b")
        with patch.object(server, "CredentialStore", return_value=store), patch.dict(os.environ, {}, clear=True):
            self.assertEqual(server.get_credentials_for_host("pc"), ("user", "a:b"))
        store.get.assert_called_once_with("pc", 4899)

    def test_legacy_json_is_opt_in(self):
        with patch.dict(os.environ, {}, clear=True), patch.object(server.CREDENTIALS_FILE.__class__, "is_file", side_effect=AssertionError("unexpected read")):
            self.assertEqual(server.load_credentials(), {})

    def test_command_reports_nonzero_exit(self):
        engine = Mock()
        engine.execute_with_status.return_value = ("failure output", 5)
        with patch.object(server, "get_telnet_session", return_value=engine):
            result = server.radmin_exec("pc", "command")
        self.assertEqual(result["status"], "command_failed")
        self.assertEqual(result["exit_code"], 5)

    def test_nonzero_without_exact_code_is_a_failure(self):
        engine = Mock()
        engine.execute_with_status.return_value = ("failure output", None)
        with patch.object(server, "get_telnet_session", return_value=engine):
            result = server.radmin_exec("pc", "command")
        self.assertEqual(result["status"], "command_failed")
        self.assertIsNone(result["exit_code"])
        engine.close.assert_called_once()

    def test_timeout_is_not_reported_as_success(self):
        engine = Mock()
        engine.execute_with_status.side_effect = TimeoutError("unknown")
        with patch.object(server, "get_telnet_session", return_value=engine):
            with self.assertRaises(TimeoutError):
                server.radmin_exec("pc", "command")


if __name__ == "__main__":
    unittest.main()
