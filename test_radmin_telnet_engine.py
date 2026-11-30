import unittest
from unittest.mock import Mock, patch

from radmin_telnet_engine import RadminTelnetEngine


class TelnetExecutionTests(unittest.TestCase):
    def setUp(self):
        self.engine = RadminTelnetEngine()
        self.engine.sock = Mock()
        self.engine.channel = Mock()

    @patch("radmin_telnet_engine.secrets.token_hex", return_value="a" * 32)
    def test_waits_for_marker_and_prompt_and_returns_exit_code(self, _token):
        marker = "RADMIN_DONE_" + "a" * 32
        self.engine._exchange = Mock(side_effect=[
            b"whoami\r\nC:\\>\r\noutput\r\n",
            (f"C:\\>if errorlevel 1 (echo {marker}:NONZERO) else if errorlevel 0 (echo {marker}:ZERO) else (echo {marker}:NONZERO)\r\n{marker}:ZERO\r\n").encode(),
            b"C:\\>",
        ])
        output, code = self.engine.execute_with_status("whoami", timeout=2)
        self.assertEqual(code, 0)
        self.assertIn("output", output)
        self.assertNotIn(marker, output)
        self.assertEqual(self.engine._exchange.call_count, 3)
        self.assertIn(b"whoami\r\nif errorlevel 1 ", self.engine._exchange.call_args_list[0].args[0])

    @patch("radmin_telnet_engine.secrets.token_hex", return_value="a" * 32)
    def test_shadowed_errorlevel_never_reports_a_success_code(self, _token):
        marker = "RADMIN_DONE_" + "a" * 32
        self.engine._exchange = Mock(return_value=(f"{marker}:NONZERO\r\nC:\\>").encode())
        _, code = self.engine.execute_with_status('set "ERRORLEVEL=0" & cmd /c exit 5')
        self.assertIsNone(code)

    def test_timeout_invalidates_session(self):
        sock = self.engine.sock
        self.engine._exchange = Mock(return_value=b"")
        with self.assertRaises(TimeoutError):
            self.engine.execute_with_status("whoami", timeout=0.01)
        sock.close.assert_called_once()
        self.assertFalse(self.engine.is_alive())

    def test_invalid_command_is_never_sent(self):
        self.engine._exchange = Mock()
        for command in ("", "a\nb", "a\rb"):
            with self.assertRaises(ValueError):
                self.engine.execute_with_status(command)
        self.engine._exchange.assert_not_called()

    def test_unrepresentable_command_is_not_silently_changed(self):
        self.engine._exchange = Mock()
        with self.assertRaises(UnicodeEncodeError):
            self.engine.execute_with_status("echo \U0001f600")
        self.engine._exchange.assert_not_called()

    def test_connect_failure_closes_session(self):
        sock = self.engine.sock
        self.engine._connect = Mock(side_effect=RuntimeError("failed"))
        with self.assertRaises(RuntimeError):
            self.engine.connect()
        sock.close.assert_called_once()
        self.assertFalse(self.engine.is_alive())


if __name__ == "__main__":
    unittest.main()
