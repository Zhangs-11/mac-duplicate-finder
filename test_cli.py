import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

import mac_duplicate_finder as tool


def run_cli(*args):
    return subprocess.run(
        [sys.executable, tool.__file__, *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )


class Checks(unittest.TestCase):
    def test_help(self):
        out = subprocess.check_output([sys.executable, tool.__file__, "--help"])
        self.assertIn(b"--help", out)

    def test_version(self):
        proc = run_cli("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertIn(tool.__version__, proc.stdout)

    def test_package(self):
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

    def test_two_stage_partial_hash_filtering(self):
        # Files larger than PARTIAL_HASH_THRESHOLD (8192 bytes)
        head = b"A" * 4096
        mid1 = b"M" * 4096
        mid2 = b"N" * 4096
        tail1 = b"Z" * 4096
        tail2 = b"Y" * 4096

        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            # Same size, same head, different tail -> rejected by partial_hash
            (folder / "diff_tail_a.bin").write_bytes(head + mid1 + tail1)
            (folder / "diff_tail_b.bin").write_bytes(head + mid1 + tail2)
            # Same size, different head -> rejected by partial_hash
            (folder / "diff_head.bin").write_bytes(b"B" * 4096 + mid1 + tail1)
            # Same size, same head and tail, different middle -> passes partial_hash, caught by full SHA-256
            (folder / "diff_mid.bin").write_bytes(head + mid2 + tail1)
            # True duplicate of diff_tail_a.bin
            (folder / "true_dup.bin").write_bytes(head + mid1 + tail1)

            with mock.patch.object(
                tool, "disk_hash", wraps=tool.disk_hash
            ) as spy_disk_hash:
                rows = list(tool.duplicates(folder, 1))

            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["files"], ["diff_tail_a.bin", "true_dup.bin"])
            self.assertEqual(rows[0]["bytes_each"], 12288)
            # diff_tail_b.bin and diff_head.bin had unique partial hashes, so full disk_hash
            # should only have been called for the 3 files sharing (head, tail1).
            hashed_names = {call.args[0].name for call in spy_disk_hash.call_args_list}
            self.assertEqual(
                hashed_names, {"diff_tail_a.bin", "diff_mid.bin", "true_dup.bin"}
            )

    def test_hardlink_deduplication_and_zero_inode_safety(self):
        payload = b"x" * 2048
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            original = folder / "original.bin"
            original.write_bytes(payload)
            hardlink = folder / "hardlink.bin"
            os.link(original, hardlink)

            # Hard link points to same inode (st_nlink > 1) -> not a duplicate
            self.assertEqual(list(tool.duplicates(folder, 1)), [])

            # Adding an independent copy should still report only 1 copy from the hardlink pair
            independent = folder / "copy.bin"
            independent.write_bytes(payload)
            rows = list(tool.duplicates(folder, 1))
            self.assertEqual(len(rows), 1)
            self.assertEqual(len(rows[0]["files"]), 2)
            self.assertIn("copy.bin", rows[0]["files"])

        # Simulate a filesystem with st_ino == 0 (e.g. FAT32/exFAT)
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            a = folder / "a.bin"
            b = folder / "b.bin"
            a.write_bytes(payload)
            b.write_bytes(payload)

            real_lstat = Path.lstat

            def zero_inode_lstat(self_path):
                st = real_lstat(self_path)
                vals = list(st)
                vals[stat.ST_INO] = 0
                vals[stat.ST_NLINK] = 2
                return os.stat_result(vals)

            with mock.patch.object(Path, "lstat", zero_inode_lstat):
                # Also patch _check_unchanged since mocked st_ino=0 still matches itself
                rows = list(tool.duplicates(folder, 1))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["files"], ["a.bin", "b.bin"])

    def test_symlink_skipped_in_duplicate_scan(self):
        payload = b"symlink-test" * 100
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            target = folder / "real.bin"
            target.write_bytes(payload)
            link = folder / "link.bin"
            try:
                os.symlink(target, link)
            except OSError:
                # Fallback for unprivileged Windows environments without Developer Mode
                link.write_bytes(payload)
                real_lstat = Path.lstat

                def fake_symlink_lstat(self_path):
                    st = real_lstat(self_path)
                    if self_path.name == "link.bin":
                        vals = list(st)
                        vals[stat.ST_MODE] = stat.S_IFLNK | 0o777
                        return os.stat_result(vals)
                    return st

                with mock.patch.object(Path, "lstat", fake_symlink_lstat):
                    self.assertEqual(list(tool.duplicates(folder, 1)), [])
                return

            self.assertEqual(list(tool.duplicates(folder, 1)), [])

    def test_min_bytes_and_exclude_and_top_and_sorting(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            # Group 1: 4 copies x 1000 bytes -> 3000 bytes reclaimable (largest savings!)
            for i in range(4):
                (folder / f"many_{i}.dat").write_bytes(b"1" * 1000)
            # Group 2: 2 copies x 2000 bytes -> 2000 bytes reclaimable
            (folder / "big_a.dat").write_bytes(b"2" * 2000)
            (folder / "big_b.dat").write_bytes(b"2" * 2000)
            # Small duplicates below --min-bytes 500
            (folder / "tiny_a.dat").write_bytes(b"3" * 100)
            (folder / "tiny_b.dat").write_bytes(b"3" * 100)
            # Excluded files & directories
            (folder / ".DS_Store").write_bytes(b"2" * 2000)
            (folder / "skip.tmp").write_bytes(b"2" * 2000)
            nm = folder / "node_modules" / "pkg"
            nm.mkdir(parents=True)
            (nm / "dup1.js").write_bytes(b"4" * 5000)
            (nm / "dup2.js").write_bytes(b"4" * 5000)

            proc = run_cli(
                str(folder),
                "--min-bytes",
                "500",
                "--exclude",
                ".DS_Store",
                "--exclude",
                "node_modules",
                "--exclude",
                "*.tmp",
                "--top",
                "1",
                "--json",
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)

            self.assertEqual(data["summary"]["duplicate_groups"], 2)
            self.assertEqual(data["summary"]["displayed_groups"], 1)
            self.assertEqual(data["summary"]["duplicate_files"], 6)
            self.assertEqual(data["summary"]["redundant_files"], 4)
            self.assertEqual(data["summary"]["reclaimable_bytes"], 5000)
            self.assertEqual(data["summary"]["reclaimable_human"], "4.9 KiB")
            self.assertEqual(data["warnings"], [])

            # Top group should be the 4 x 1000 group (3000 bytes reclaimable > 2000)
            self.assertEqual(len(data["groups"]), 1)
            self.assertEqual(data["groups"][0]["reclaimable_bytes"], 3000)
            self.assertEqual(
                data["groups"][0]["files"],
                ["many_0.dat", "many_1.dat", "many_2.dat", "many_3.dat"],
            )

    def test_human_readable_output_and_reclaimable_space(self):
        self.assertEqual(tool.format_bytes(512), "512 B")
        self.assertEqual(tool.format_bytes(1024), "1.0 KiB")
        self.assertEqual(tool.format_bytes(1024 * 1024), "1.0 MiB")

        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            # Empty scan
            proc_empty = run_cli(str(folder), "--min-bytes", "1")
            self.assertEqual(proc_empty.returncode, 0)
            self.assertIn("No duplicate files found", proc_empty.stdout)

            # With duplicates (3 x 4096 = 8.0 KiB reclaimable)
            for name in ("a.txt", "b.txt", "c.txt"):
                (folder / name).write_bytes(b"H" * 4096)
            proc = run_cli(str(folder), "--min-bytes", "1")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("Duplicate scan summary", proc.stdout)
            self.assertIn("Reclaimable:", proc.stdout)
            self.assertIn("8.0 KiB", proc.stdout)
            self.assertIn("3 copies × 4.0 KiB", proc.stdout)
            self.assertIn("Read-only scan", proc.stdout)

    def test_permission_error_graceful_vs_strict(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "ok_a.bin").write_bytes(b"ok" * 512)
            (folder / "ok_b.bin").write_bytes(b"ok" * 512)
            blocked = folder / "secret.bin"
            blocked.write_bytes(b"ok" * 512)

            real_lstat = Path.lstat

            def deny_secret(self_path):
                if self_path.name == "secret.bin":
                    raise PermissionError(13, "Permission denied", str(self_path))
                return real_lstat(self_path)

            with mock.patch.object(Path, "lstat", deny_secret):
                result = tool.scan_duplicates(folder, 1, strict=False)
                self.assertEqual(len(result["groups"]), 1)
                self.assertEqual(result["groups"][0]["files"], ["ok_a.bin", "ok_b.bin"])
                self.assertEqual(result["summary"]["warning_count"], 1)
                self.assertIn("secret.bin", result["warnings"][0])

                with self.assertRaises(PermissionError):
                    tool.scan_duplicates(folder, 1, strict=True)

            # Also verify walk onerror graceful handling
            def fake_walk(top, topdown=True, onerror=None):
                if onerror:
                    onerror(PermissionError(13, "Permission denied", str(folder / "noaccess")))
                yield (str(folder), [], ["ok_a.bin", "ok_b.bin"])

            with mock.patch.object(os, "walk", fake_walk):
                res = tool.scan_duplicates(folder, 1, strict=False)
                self.assertEqual(len(res["groups"]), 1)
                self.assertEqual(len(res["warnings"]), 1)
                self.assertIn("noaccess", res["warnings"][0])

                with self.assertRaises(PermissionError):
                    tool.scan_duplicates(folder, 1, strict=True)

    def test_zip_verify_pass_missing_and_content_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            extracted = base / "extracted"
            extracted.mkdir()
            (extracted / "sub").mkdir()
            (extracted / "a.txt").write_text("hello", encoding="utf-8")
            (extracted / "sub" / "b.txt").write_text("world", encoding="utf-8")

            archive = base / "bundle.zip"
            with zipfile.ZipFile(archive, "w") as zf:
                zf.write(extracted / "a.txt", "a.txt")
                zf.write(extracted / "sub" / "b.txt", "sub/b.txt")

            # Pass (human)
            proc_ok = run_cli(str(extracted), "--zip", str(archive))
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
            self.assertIn("2 file(s) matched", proc_ok.stdout)

            # Pass (--json)
            proc_json = run_cli(str(extracted), "--zip", str(archive), "--json")
            self.assertEqual(proc_json.returncode, 0, proc_json.stderr)
            payload = json.loads(proc_json.stdout)
            self.assertEqual(payload["status"], "ok")
            self.assertEqual(payload["verified_files"], 2)
            self.assertEqual(payload["extra_files"], [])

            # Content mismatch (same length, different bytes)
            (extracted / "a.txt").write_text("hxllo", encoding="utf-8")
            proc_diff = run_cli(str(extracted), "--zip", str(archive))
            self.assertNotEqual(proc_diff.returncode, 0)
            self.assertIn("Content mismatch", proc_diff.stderr)
            self.assertNotIn("Traceback", proc_diff.stderr)

            # Size mismatch
            (extracted / "a.txt").write_text("hello world!", encoding="utf-8")
            proc_size = run_cli(str(extracted), "--zip", str(archive))
            self.assertNotEqual(proc_size.returncode, 0)
            self.assertIn("Size mismatch", proc_size.stderr)

            # Missing file
            (extracted / "a.txt").unlink()
            proc_miss = run_cli(str(extracted), "--zip", str(archive))
            self.assertNotEqual(proc_miss.returncode, 0)
            self.assertIn("Missing file", proc_miss.stderr)

    def test_zip_unsafe_paths_and_symlink_in_zip(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            extracted = base / "out"
            extracted.mkdir()

            for idx, bad_name in enumerate(["../evil.txt", "/etc/passwd", "a\\b.txt"]):
                archive = base / f"bad_{idx}.zip"
                with zipfile.ZipFile(archive, "w") as zf:
                    zf.writestr(bad_name, "boom")
                with self.assertRaises(ValueError):
                    tool.verify(archive, extracted)

            # Symlink member inside ZIP
            sym_zip = base / "symlink.zip"
            with zipfile.ZipFile(sym_zip, "w") as zf:
                info = zipfile.ZipInfo("link.txt")
                info.external_attr = (stat.S_IFLNK | 0o777) << 16
                zf.writestr(info, "target.txt")
            with self.assertRaises(ValueError):
                tool.verify(sym_zip, extracted)

    def test_zip_macos_metadata_hint_and_ignore_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            extracted = base / "extracted"
            extracted.mkdir()
            (extracted / "photo.jpg").write_bytes(b"JPEGDATA")

            archive = base / "finder.zip"
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("__MACOSX/._photo.jpg", b"appledouble")
                zf.writestr(".DS_Store", b"dsstore")
                zf.writestr("photo.jpg", b"JPEGDATA")

            # Strict default fails with helpful hint mentioning --ignore-macos-metadata
            proc_strict = run_cli(str(extracted), "--zip", str(archive))
            self.assertNotEqual(proc_strict.returncode, 0)
            self.assertIn("--ignore-macos-metadata", proc_strict.stderr)

            # With --ignore-macos-metadata -> passes
            proc_ok = run_cli(
                str(extracted), "--zip", str(archive), "--ignore-macos-metadata"
            )
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
            self.assertIn("1 file(s) matched", proc_ok.stdout)
            self.assertIn("Skipped 2 macOS metadata", proc_ok.stdout)

    def test_zip_single_top_level_folder_hint(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            photos = base / "photos"
            photos.mkdir()
            (photos / "img1.jpg").write_bytes(b"IMG1")
            (photos / "img2.jpg").write_bytes(b"IMG2")

            archive = base / "photos.zip"
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("photos/img1.jpg", b"IMG1")
                zf.writestr("photos/img2.jpg", b"IMG2")

            # Common mistake: passing base/photos instead of base
            proc_wrong = run_cli(str(photos), "--zip", str(archive))
            self.assertNotEqual(proc_wrong.returncode, 0)
            self.assertIn("top-level folder 'photos'", proc_wrong.stderr)
            self.assertIn("parent directory", proc_wrong.stderr)

            # Passing parent directory base works
            proc_right = run_cli(str(base), "--zip", str(archive))
            self.assertEqual(proc_right.returncode, 0, proc_right.stderr)
            self.assertIn("2 file(s) matched", proc_right.stdout)

    def test_zip_check_extra(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            extracted = base / "extracted"
            extracted.mkdir()
            (extracted / "doc.txt").write_text("ok", encoding="utf-8")

            # Place archive inside extracted to verify the archive itself is not flagged as extra
            archive = extracted / "archive.zip"
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("doc.txt", "ok")

            proc_clean = run_cli(
                str(extracted), "--zip", str(archive), "--check-extra"
            )
            self.assertEqual(proc_clean.returncode, 0, proc_clean.stderr)

            # Add an extra file and macOS metadata file
            (extracted / "stray.txt").write_text("extra", encoding="utf-8")
            (extracted / ".DS_Store").write_bytes(b"meta")

            proc_extra = run_cli(
                str(extracted),
                "--zip",
                str(archive),
                "--check-extra",
                "--ignore-macos-metadata",
                "--json",
            )
            self.assertEqual(proc_extra.returncode, 1)
            data = json.loads(proc_extra.stdout)
            self.assertEqual(data["status"], "extra_files")
            self.assertEqual(data["verified_files"], 1)
            self.assertEqual(data["extra_files"], ["stray.txt"])

            # Python API verify(..., check_extra=True) raises ValueError
            with self.assertRaises(ValueError):
                tool.verify(archive, extracted, check_extra=True)

    def test_cli_friendly_errors_no_traceback(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            # Missing directory
            proc_nodir = run_cli(str(base / "does-not-exist"))
            self.assertNotEqual(proc_nodir.returncode, 0)
            self.assertNotIn("Traceback", proc_nodir.stderr)

            # Missing ZIP
            proc_nozip = run_cli(str(base), "--zip", str(base / "missing.zip"))
            self.assertNotEqual(proc_nozip.returncode, 0)
            self.assertIn("Error:", proc_nozip.stderr)
            self.assertNotIn("Traceback", proc_nozip.stderr)

            # Corrupt ZIP
            corrupt = base / "corrupt.zip"
            corrupt.write_bytes(b"not a zip file")
            proc_corrupt = run_cli(str(base), "--zip", str(corrupt))
            self.assertNotEqual(proc_corrupt.returncode, 0)
            self.assertIn("Error:", proc_corrupt.stderr)
            self.assertNotIn("Traceback", proc_corrupt.stderr)

            # Encrypted ZIP entry (set real ZIP general-purpose encryption bit 0x1)
            (base / "secret.txt").write_bytes(b"hello")
            enc_zip = base / "encrypted.zip"
            with zipfile.ZipFile(enc_zip, "w") as zf:
                zf.writestr("secret.txt", b"hello")
            raw = bytearray(enc_zip.read_bytes())
            lfh = raw.index(b"PK\x03\x04")
            cdh = raw.index(b"PK\x01\x02")
            raw[lfh + 6] |= 0x01
            raw[cdh + 8] |= 0x01
            enc_zip.write_bytes(bytes(raw))
            proc_enc = run_cli(str(base), "--zip", str(enc_zip))
            self.assertNotEqual(proc_enc.returncode, 0)
            self.assertIn("Error:", proc_enc.stderr)
            self.assertIn("encrypted", proc_enc.stderr.lower())
            self.assertNotIn("Traceback", proc_enc.stderr)

            # Invalid flags
            proc_bad_top = run_cli(str(base), "--top", "0")
            self.assertNotEqual(proc_bad_top.returncode, 0)
            proc_bad_flag = run_cli(str(base), "--check-extra")
            self.assertNotEqual(proc_bad_flag.returncode, 0)


if __name__ == "__main__":
    unittest.main()
