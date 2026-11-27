import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from radmin_manager import connection_command, prepare_batch, validate_files


class ManagerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.viewer = self.root / "Radmin.exe"
        self.viewer.touch()

    def source(self, name="report.txt", content=b"payload"):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        return path

    def test_connection_uses_only_file_mode(self):
        self.assertEqual(connection_command(self.viewer, " 192.168.1.20 ", "4899"),
                         [str(self.viewer), "/connect:192.168.1.20:4899", "/file"])

    def test_dns_and_port_boundaries(self):
        for host in ("pc-01", "pc.example.org", "pc.example.org."):
            for port in (1, 65535):
                self.assertEqual(connection_command(self.viewer, host, port)[1], f"/connect:{host}:{port}")

    def test_rejects_invalid_targets_and_arguments(self):
        for host in ("", "/shutdown", "pc /shutdown", "pc:4899", "a&b", "-pc", "pc..org", "999.1.1.1", "::1"):
            with self.subTest(host=host), self.assertRaises(ValueError):
                connection_command(self.viewer, host, 4899)
        for port in (0, 65536, -1, "4899 /shutdown", "no", "1.5"):
            with self.subTest(port=port), self.assertRaises(ValueError):
                connection_command(self.viewer, "pc", port)

    def test_rejects_missing_or_wrong_viewer(self):
        for viewer in (self.root / "missing.exe", self.source("other.exe")):
            with self.assertRaises(ValueError):
                connection_command(viewer, "pc", 4899)

    def test_queue_requires_regular_files_and_distinct_names(self):
        for paths in ([], [self.root], [self.source("a/report.txt"), self.source("b/REPORT.txt")]):
            with self.subTest(paths=paths), self.assertRaises(ValueError):
                validate_files(paths)

    def test_missing_source_fails(self):
        with self.assertRaises(FileNotFoundError):
            validate_files([self.root / "missing.txt"])

    def test_prepares_independent_copies_with_unicode_names(self):
        source = self.source("данные/отчёт.txt")
        progress = []
        batch = prepare_batch([source], self.root / "batches", lambda *args: progress.append(args))
        copied = batch / source.name
        self.assertEqual(copied.read_bytes(), b"payload")
        copied.write_bytes(b"changed")
        self.assertEqual(source.read_bytes(), b"payload")
        self.assertEqual(progress, [(1, 1, source.name)])

    def test_batches_have_unique_directories(self):
        source = self.source()
        root = self.root / "batches"
        self.assertNotEqual(prepare_batch([source], root), prepare_batch([source], root))

    def test_failed_copy_removes_partial_batch(self):
        source = self.source()
        root = self.root / "batches"
        with patch("radmin_manager.shutil.copy2", side_effect=OSError("read failure")):
            with self.assertRaises(OSError):
                prepare_batch([source], root)
        self.assertEqual(list(root.iterdir()), [])
        self.assertEqual(source.read_bytes(), b"payload")

    def test_low_disk_space_prevents_copy(self):
        source = self.source()
        with patch("radmin_manager.shutil.disk_usage") as usage:
            usage.return_value.free = 0
            with self.assertRaises(ValueError):
                prepare_batch([source], self.root / "batches")

    def test_changing_source_removes_batch(self):
        source = self.source()
        root = self.root / "batches"

        def change_during_copy(original, target):
            Path(target).write_bytes(b"payload")
            original.write_bytes(b"updated content")

        with patch("radmin_manager.shutil.copy2", side_effect=change_during_copy):
            with self.assertRaises(ValueError):
                prepare_batch([source], root)
        self.assertEqual(list(root.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
