# mac-duplicate-finder

Read-only SHA-256 duplicate file finder and ZIP extraction verifier for macOS (also works on Linux and Windows) — **zero external dependencies**, Python 3.11+ standard library only.

只读的 SHA-256 重复文件查找与 ZIP 解压一致性校验工具（无第三方依赖，仅用 Python 3.11+ 标准库）。

---

## Why / 解决什么问题

1. **Safely audit `~/Downloads` before cleanup / 清理下载目录前先安全盘点**
   Downloads folders accumulate duplicate installers, exported videos, and `file (1).jpg` copies. `mac-duplicate-finder` groups byte-identical files, sorts them by reclaimable space (largest savings first), and shows exact SHA-256 hashes — **without touching a single file**.
2. **Verify Finder ZIP extractions before deleting the `.zip` / 删除 `.zip` 前确认解压完整无损**
   Have both `photos.zip` and an extracted `photos/` folder sitting in `~/Downloads`? Verify every member's path, size, and SHA-256 digest directly against the archive without re-extracting, with first-class handling for macOS Finder's `__MACOSX/` AppleDouble metadata and optional extra-file detection.

---

## Read-Only Safety Guarantee / 只读安全保证

- **Never modifies user files:** This tool has no delete, move, trash, or overwrite code paths.
- **Zero false positives:** Large files (`> 8 KiB`) use fast two-stage hashing (4 KiB head + 4 KiB tail partial digest first), and **every reported duplicate is verified with full SHA-256**.
- **Detects concurrent changes:** Compares file stat metadata before and after reading so files modified mid-scan are flagged instead of silently misclassified.
- **Hard-link & symlink safe:** Skips symlinks, avoids double-counting POSIX hard links (`st_ino != 0 and st_nlink > 1`), and remains safe on zero-inode filesystems (exFAT / FAT32).
- **Safe ZIP inspection:** Rejects path traversal (`..`), absolute paths, backslashes, and symlink entries inside archives or target directories.

---

## Installation / 安装

Requires **Python 3.11+**. No third-party runtime packages are installed.

### `pipx` (recommended / 推荐)

```sh
pipx install git+https://github.com/Zhangs-11/mac-duplicate-finder.git
mac-duplicate-finder --version
```

### `uv tool`

```sh
uv tool install git+https://github.com/Zhangs-11/mac-duplicate-finder.git
```

### `pip` (from local clone)

```sh
git clone https://github.com/Zhangs-11/mac-duplicate-finder.git
cd mac-duplicate-finder
pip install .
```

### Run directly without installing / 免安装直接运行

```sh
python3 mac_duplicate_finder.py --help
```

---

## Usage Examples / 使用示例

### 1. Scan for duplicate files (human-readable report) / 扫描重复文件

```sh
mac-duplicate-finder downloads --exclude .DS_Store
```

Example output (captured from synthetic test data):

```text
Duplicate scan summary
  Directory:        downloads
  Duplicate groups: 2
  Duplicate files:  5 (3 redundant copies)
  Reclaimable:      5.1 MiB (5,400,000 bytes)

1. Reclaimable 4.6 MiB — 3 copies × 2.3 MiB [sha256: e1b998104313]
   - backups/clip-copy.mov
   - backups/clip-old.mov
   - clip.mov

2. Reclaimable 585.9 KiB — 2 copies × 585.9 KiB [sha256: f516783c886b]
   - photos/img_001 (1).jpg
   - photos/img_001.jpg

Note: Read-only scan; no files were modified or deleted.
```

### 2. Exclude folders, limit results, or output JSON / 排除目录、限制条数与 JSON 输出

```sh
mac-duplicate-finder downloads \
  --exclude .DS_Store \
  --exclude node_modules \
  --exclude .git \
  --top 1 \
  --json
```

Example output:

```json
{
  "summary": {
    "duplicate_groups": 2,
    "duplicate_files": 5,
    "redundant_files": 3,
    "reclaimable_bytes": 5400000,
    "reclaimable_human": "5.1 MiB",
    "min_bytes": 65536,
    "warning_count": 0,
    "displayed_groups": 1
  },
  "groups": [
    {
      "sha256": "e1b9981043132f40260b2c63ac78c6d3670cb73ded4e259d28ce782105cf2f2c",
      "bytes_each": 2400000,
      "reclaimable_bytes": 4800000,
      "files": [
        "backups/clip-copy.mov",
        "backups/clip-old.mov",
        "clip.mov"
      ]
    }
  ],
  "warnings": []
}
```

### 3. Verify an extracted ZIP archive / 校验 ZIP 解压结果

Point `directory` to the root folder matching the archive's internal paths (e.g., if `photos.zip` contains `photos/img_001.jpg`, pass the parent folder `downloads`):

```sh
mac-duplicate-finder downloads --zip downloads/photos.zip --ignore-macos-metadata
```

Example output:

```text
ZIP verification passed: 2 file(s) matched.
Skipped 1 macOS metadata entry/entries.
```

If you omit `--ignore-macos-metadata` on a Finder-created ZIP, strict mode fails with a clear hint:

```text
Error: Missing file: '__MACOSX/photos/._img_001.jpg'
Hint: This entry is macOS Finder metadata. Re-run with --ignore-macos-metadata to skip __MACOSX/, ._*, and .DS_Store entries.
```

If you accidentally pass the inner folder (`downloads/photos`) instead of its parent (`downloads`), the tool detects the matching top-level folder and hints at the fix:

```text
Error: Missing file: 'photos/img_001.jpg'
Hint: All archive files are inside top-level folder 'photos', which matches the target directory name. Try passing its parent directory instead.
```

### 4. Also check for extra files in the target folder / 同时检查目录中多余文件

```sh
mac-duplicate-finder downloads \
  --zip downloads/photos.zip \
  --ignore-macos-metadata \
  --check-extra
```

Example output when extra files exist (exits with status `1`; note that the archive file itself is ignored if it sits inside `directory`):

```text
ZIP verification failed: 2 archive file(s) matched, but found 3 extra file(s) not in archive:
  - backups/clip-copy.mov
  - backups/clip-old.mov
  - clip.mov
```

---

## CLI Options / 命令行参数

| Flag | Default | Description |
| --- | --- | --- |
| `directory` | *(required)* | Target directory to scan for duplicates or verify against `--zip`. |
| `--zip PATH` | — | Switch to ZIP verification mode against `PATH`. |
| `--min-bytes N` | `65536` (64 KiB) | Minimum file size in bytes for duplicate scanning. |
| `--exclude PATTERN` | — | Glob or file/folder name to skip in duplicate scan (repeatable, e.g. `--exclude .DS_Store --exclude node_modules`). |
| `--top N` | all | Show only the top `N` duplicate groups by reclaimable bytes. |
| `--json` | off | Emit structured JSON instead of a human-readable report. |
| `--strict` | off | Fail immediately on unreadable paths or files modified during scan (default: record warning and continue). |
| `--ignore-macos-metadata` | off | *(With `--zip`)* Ignore macOS Finder metadata (`__MACOSX/`, `._*`, `.DS_Store`). |
| `--check-extra` | off | *(With `--zip`)* Fail and list files in `directory` that are not in the archive. |
| `--version` | — | Print version (`0.2.0`) and exit. |

### JSON Schema / JSON 输出结构

- **Duplicate scan (`--json`):**
  - `summary`: `{ duplicate_groups, displayed_groups, duplicate_files, redundant_files, reclaimable_bytes, reclaimable_human, min_bytes, warning_count }`
  - `groups`: array of `{ sha256, bytes_each, reclaimable_bytes, files }` sorted by `reclaimable_bytes` descending
  - `warnings`: array of skipped/unreadable path messages
- **ZIP verify (`--zip ... --json`):**
  - `{ status: "ok" | "extra_files", verified_files, skipped_macos_metadata, extra_files }`

---

## Honest Limitations / 已知边界与注意事项

- **APFS clones (`clonefile` / Copy-on-Write):** On macOS APFS, files duplicated in Finder or via `cp -c` share physical storage blocks even though they have distinct inodes. Deleting one APFS clone will **not** immediately reclaim its full reported `reclaimable_bytes` until all clones referencing those blocks are removed.
- **Identical bytes ≠ safe to delete:** Two projects, backups, or git repositories can legitimately contain identical files. Review paths before deleting anything manually.
- **ZIP verification scope:** Verifies regular file paths, byte sizes, and SHA-256 contents. It does **not** check empty directories, file permissions, extended attributes (`xattr`), or timestamps.
- **Encrypted ZIPs:** Password-protected ZIP archives are not supported and exit cleanly with an error.
- **Privacy reminder:** When filing an issue, remove any personal paths or filenames from copied reports.

---

## Development & Tests / 开发与测试

All tests run strictly inside temporary directories and never scan your personal folders:

```sh
python3 -m unittest -v
```

---

## License

MIT License — see [LICENSE](LICENSE).

---

## Search Keywords / 中英文搜索关键词

`macOS duplicate file finder`, `find duplicate files mac`, `SHA-256 duplicate checker`, `read-only deduplication CLI`, `verify ZIP extraction macOS`, `__MACOSX Archive Utility verify`, `clean Downloads folder safely`, `Python zero dependency CLI`, `APFS clonefile duplicate`, `mac 重复文件查找`, `macOS 清理下载目录`, `只读重复文件扫描`, `SHA256 文件去重`, `ZIP 解压完整性校验`, `删除压缩包前校验`, `忽略 __MACOSX 元数据`
