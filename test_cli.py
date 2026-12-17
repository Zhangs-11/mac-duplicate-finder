import subprocess
import sys
import unittest
from pathlib import Path

import mac_duplicate_finder as tool


class Checks(unittest.TestCase):
    def test_help(self):
        out = subprocess.check_output([sys.executable, tool.__file__, "--help"])
        self.assertIn(b"--help", out)

    def test_package(self):
        import tempfile

        src = Path(tool.__file__)
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            archive = folder / "sources.zip"
            with tool.zipfile.ZipFile(archive, "w") as package:
                package.write(src, src.name)
            self.assertEqual(tool.verify(archive, src.parent), 1)
            with self.assertRaises(ValueError):
                tool.verify(archive, folder)
            for name in ["copy", "other"]:
                (folder / name).write_bytes(src.read_bytes())
            rows = list(tool.duplicates(folder, 1))
            self.assertEqual(rows[0]["files"], ["copy", "other"])
