import argparse
import fnmatch
import hashlib
import json
import os
import stat
import sys
import zipfile
from collections import defaultdict
from pathlib import Path, PurePosixPath

__version__ = "0.2.0"

PARTIAL_SAMPLE_BYTES = 4096
PARTIAL_HASH_THRESHOLD = PARTIAL_SAMPLE_BYTES * 2


class VerificationError(ValueError):
    """Raised when ZIP extraction verification fails."""

    def __init__(self, message, *, extra_files=None):
        super().__init__(message)
        self.extra_files = list(extra_files) if extra_files else []


def format_bytes(num_bytes):
    """Format a byte count using human-readable IEC binary units."""
    if num_bytes < 1024:
        return f"{num_bytes} B"
    value = float(num_bytes)
    for unit in ("KiB", "MiB", "GiB", "TiB", "PiB"):
        value /= 1024.0
        if value < 1024.0 or unit == "PiB":
            return f"{value:.1f} {unit}"
    return f"{value:.1f} PiB"


def digest(stream):
    return hashlib.file_digest(stream, "sha256").hexdigest()


def _check_unchanged(before, after):
    if (
        not os.path.samestat(before, after)
        or before.st_size != after.st_size
        or before.st_mtime_ns != after.st_mtime_ns
    ):
        raise RuntimeError("File changed during scan")


def partial_hash(path, expected_size=None):
    """Compute a fast SHA-256 of the first and last 4 KiB of a large file."""
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise RuntimeError("Path is not a regular file")
    if expected_size is not None and before.st_size != expected_size:
        raise RuntimeError("File changed during scan")
    if before.st_size <= PARTIAL_HASH_THRESHOLD:
        return disk_hash(path)

    hasher = hashlib.sha256()
    with path.open("rb") as stream:
        head = stream.read(PARTIAL_SAMPLE_BYTES)
        stream.seek(before.st_size - PARTIAL_SAMPLE_BYTES)
        tail = stream.read(PARTIAL_SAMPLE_BYTES)
    after = path.lstat()
    _check_unchanged(before, after)
    if len(head) != PARTIAL_SAMPLE_BYTES or len(tail) != PARTIAL_SAMPLE_BYTES:
        raise RuntimeError("File changed during scan")
    hasher.update(head)
    hasher.update(tail)
    return hasher.hexdigest()


def disk_hash(path):
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise RuntimeError("Path is not a regular file")
    with path.open("rb") as stream:
        result = digest(stream)
    after = path.lstat()
    _check_unchanged(before, after)
    return result


def _relative_display(target, root):
    try:
        return Path(target).relative_to(root).as_posix()
    except ValueError:
        return str(target)


def _normalize_patterns(patterns):
    return [pat.strip("/") for pat in patterns if pat and pat.strip("/")]


def _is_excluded(path, root, patterns):
    if not patterns:
        return False
    rel_posix = path.relative_to(root).as_posix()
    name = path.name
    for pat in patterns:
        if fnmatch.fnmatch(name, pat) or fnmatch.fnmatch(rel_posix, pat):
            return True
    return False


def scan_duplicates(root, minimum=65536, *, exclude=(), strict=False):
    """Scan *root* for byte-identical files and return groups, summary, and warnings."""
    root = Path(root)
    patterns = _normalize_patterns(exclude)
    size_groups = defaultdict(list)
    seen_hardlinks = set()
    warnings = []

    def record_warning(target, exc):
        if strict:
            raise exc
        rel = _relative_display(target, root)
        reason = getattr(exc, "strerror", None) or str(exc)
        warnings.append(f"Skipped {rel}: {reason}")

    def on_walk_error(error):
        target = getattr(error, "filename", None) or root
        record_warning(target, error)

    for folder, dirnames, names in os.walk(root, topdown=True, onerror=on_walk_error):
        folder_path = Path(folder)
        if patterns:
            dirnames[:] = [
                d
                for d in dirnames
                if not _is_excluded(folder_path / d, root, patterns)
            ]
        for name in names:
            path = folder_path / name
            if patterns and _is_excluded(path, root, patterns):
                continue
            try:
                info = path.lstat()
            except OSError as exc:
                record_warning(path, exc)
                continue
            if not stat.S_ISREG(info.st_mode) or info.st_size < minimum:
                continue
            if info.st_ino != 0 and info.st_nlink > 1:
                inode = (info.st_dev, info.st_ino)
                if inode in seen_hardlinks:
                    continue
                seen_hardlinks.add(inode)
            size_groups[info.st_size].append(path)

    found_groups = []
    for size, paths in sorted(size_groups.items(), reverse=True):
        if len(paths) < 2:
            continue

        candidate_buckets = [paths]
        if size > PARTIAL_HASH_THRESHOLD:
            partial_buckets = defaultdict(list)
            for path in paths:
                try:
                    p_key = partial_hash(path, expected_size=size)
                except (OSError, RuntimeError) as exc:
                    record_warning(path, exc)
                    continue
                partial_buckets[p_key].append(path)
            candidate_buckets = [
                bucket for bucket in partial_buckets.values() if len(bucket) >= 2
            ]

        for bucket in candidate_buckets:
            hashes = defaultdict(list)
            for path in bucket:
                try:
                    full_key = disk_hash(path)
                except (OSError, RuntimeError) as exc:
                    record_warning(path, exc)
                    continue
                hashes[full_key].append(path.relative_to(root).as_posix())
            for key, rel_names in hashes.items():
                if len(rel_names) > 1:
                    sorted_files = sorted(rel_names)
                    reclaimable = size * (len(sorted_files) - 1)
                    found_groups.append(
                        {
                            "sha256": key,
                            "bytes_each": size,
                            "reclaimable_bytes": reclaimable,
                            "files": sorted_files,
                        }
                    )

    found_groups.sort(
        key=lambda g: (-g["reclaimable_bytes"], -g["bytes_each"], g["files"][0])
    )

    duplicate_files = sum(len(g["files"]) for g in found_groups)
    redundant_files = sum(len(g["files"]) - 1 for g in found_groups)
    reclaimable_bytes = sum(g["reclaimable_bytes"] for g in found_groups)

    return {
        "summary": {
            "duplicate_groups": len(found_groups),
            "duplicate_files": duplicate_files,
            "redundant_files": redundant_files,
            "reclaimable_bytes": reclaimable_bytes,
            "reclaimable_human": format_bytes(reclaimable_bytes),
            "min_bytes": minimum,
            "warning_count": len(warnings),
        },
        "groups": found_groups,
        "warnings": warnings,
    }


def duplicates(root, minimum=65536, *, exclude=(), strict=False, warnings=None):
    """Yield duplicate groups as dicts with keys sha256, bytes_each, and files."""
    result = scan_duplicates(root, minimum, exclude=exclude, strict=strict)
    if warnings is not None:
        warnings.extend(result["warnings"])
    for group in result["groups"]:
        yield {
            "sha256": group["sha256"],
            "bytes_each": group["bytes_each"],
            "files": group["files"],
        }


def _is_macos_metadata(name):
    return (
        (bool(name.parts) and name.parts[0] == "__MACOSX")
        or name.name.startswith("._")
        or name.name == ".DS_Store"
    )


def _file_identity(path, st=None):
    if st is None:
        st = path.stat()
    if st.st_ino != 0:
        return (st.st_dev, st.st_ino)
    return os.path.normcase(os.path.realpath(path))


def _validate_zip_member(info):
    name = PurePosixPath(info.filename)
    if (
        not info.filename
        or (not info.is_dir() and not name.parts)
        or name.is_absolute()
        or ".." in name.parts
        or "\\" in info.filename
        or stat.S_ISLNK(info.external_attr >> 16)
    ):
        raise VerificationError(
            f"Unsupported unsafe path or symlink in archive: {info.filename!r}"
        )
    return name


def verify_zip(archive, root, *, ignore_macos_metadata=False, check_extra=False):
    """Verify extracted files in *root* against *archive* without modifying anything."""
    archive = Path(archive)
    root = Path(root)
    if not archive.exists():
        raise VerificationError(f"ZIP archive not found: {archive}")
    if not archive.is_file():
        raise VerificationError(f"ZIP archive is not a regular file: {archive}")

    seen_keys = set()
    matched_realpaths = set()
    skipped_macos_metadata = 0

    with zipfile.ZipFile(archive) as package:
        infos = package.infolist()

        content_members = []
        for info in infos:
            name = _validate_zip_member(info)
            if not info.is_dir() and not _is_macos_metadata(name):
                content_members.append(name)

        single_top_folder_matches_root = (
            bool(content_members)
            and all(len(member.parts) >= 2 for member in content_members)
            and {member.parts[0] for member in content_members} == {root.name}
        )

        for info in infos:
            name = PurePosixPath(info.filename)
            if info.is_dir():
                continue
            if ignore_macos_metadata and _is_macos_metadata(name):
                skipped_macos_metadata += 1
                continue

            path = root
            for part in name.parts:
                path = path / part
                if path.is_symlink():
                    raise VerificationError(
                        f"Directory contains symlink: {name.as_posix()!r}"
                    )

            if not path.is_file():
                msg = f"Missing file: {name.as_posix()!r}"
                if not ignore_macos_metadata and _is_macos_metadata(name):
                    msg += (
                        "\nHint: This entry is macOS Finder metadata. "
                        "Re-run with --ignore-macos-metadata to skip __MACOSX/, ._*, and .DS_Store entries."
                    )
                elif single_top_folder_matches_root:
                    msg += (
                        f"\nHint: All archive files are inside top-level folder {root.name!r}, "
                        "which matches the target directory name. "
                        "Try passing its parent directory instead."
                    )
                raise VerificationError(msg)

            st = path.stat()
            if st.st_size != info.file_size:
                msg = (
                    f"Size mismatch for {name.as_posix()!r} "
                    f"(expected {info.file_size} bytes, found {st.st_size} bytes)"
                )
                if not ignore_macos_metadata and _is_macos_metadata(name):
                    msg += (
                        "\nHint: This entry is macOS Finder metadata. "
                        "Re-run with --ignore-macos-metadata to skip __MACOSX/, ._*, and .DS_Store entries."
                    )
                raise VerificationError(msg)

            key = _file_identity(path, st)
            if key in seen_keys:
                raise VerificationError(
                    f"Multiple archive members map to the same file: {name.as_posix()!r}"
                )
            seen_keys.add(key)
            matched_realpaths.add(os.path.normcase(os.path.realpath(path)))

            with package.open(info) as stream:
                if digest(stream) != disk_hash(path):
                    msg = f"Content mismatch for {name.as_posix()!r}"
                    if not ignore_macos_metadata and _is_macos_metadata(name):
                        msg += (
                            "\nHint: This entry is macOS Finder metadata. "
                            "Re-run with --ignore-macos-metadata to skip __MACOSX/, ._*, and .DS_Store entries."
                        )
                    raise VerificationError(msg)

    if not seen_keys:
        raise VerificationError("Archive contains no verifiable regular files")

    extra_files = []
    if check_extra:
        archive_realpath = os.path.normcase(os.path.realpath(archive))

        def on_extra_walk_error(error):
            raise VerificationError(
                f"Cannot inspect directory while checking extra files: {error}"
            ) from error

        for folder, dirnames, names in os.walk(
            root, topdown=True, onerror=on_extra_walk_error
        ):
            folder_path = Path(folder)
            if ignore_macos_metadata:
                dirnames[:] = [d for d in dirnames if d != "__MACOSX"]
            for name in names:
                path = folder_path / name
                rel = PurePosixPath(path.relative_to(root).as_posix())
                if ignore_macos_metadata and _is_macos_metadata(rel):
                    continue
                if path.is_symlink():
                    extra_files.append(rel.as_posix())
                    continue
                realpath = os.path.normcase(os.path.realpath(path))
                if realpath == archive_realpath or realpath in matched_realpaths:
                    continue
                extra_files.append(rel.as_posix())
        extra_files.sort()

    return {
        "status": "extra_files" if extra_files else "ok",
        "verified_files": len(seen_keys),
        "skipped_macos_metadata": skipped_macos_metadata,
        "extra_files": extra_files,
    }


def verify(archive, root, *, ignore_macos_metadata=False, check_extra=False):
    """Verify *archive* against *root* and return the count of matched regular files."""
    result = verify_zip(
        archive,
        root,
        ignore_macos_metadata=ignore_macos_metadata,
        check_extra=check_extra,
    )
    if result["extra_files"]:
        preview = ", ".join(result["extra_files"][:5])
        more = (
            f" (and {len(result['extra_files']) - 5} more)"
            if len(result["extra_files"]) > 5
            else ""
        )
        raise VerificationError(
            f"Found {len(result['extra_files'])} extra file(s) not in archive: {preview}{more}",
            extra_files=result["extra_files"],
        )
    return result["verified_files"]


def _render_duplicate_report(result, directory, *, top=None):
    summary = result["summary"]
    groups = result["groups"]
    warnings = result["warnings"]
    shown = groups[:top] if top is not None else groups

    lines = []
    if not groups:
        lines.append(
            f"No duplicate files found in {directory} "
            f"(min size: {format_bytes(summary['min_bytes'])})."
        )
    else:
        group_label = str(summary["duplicate_groups"])
        if top is not None and len(shown) < len(groups):
            group_label += f" (showing top {len(shown)})"
        lines.extend(
            [
                "Duplicate scan summary",
                f"  Directory:        {directory}",
                f"  Duplicate groups: {group_label}",
                f"  Duplicate files:  {summary['duplicate_files']} "
                f"({summary['redundant_files']} redundant copies)",
                f"  Reclaimable:      {summary['reclaimable_human']} "
                f"({summary['reclaimable_bytes']:,} bytes)",
            ]
        )
        if warnings:
            lines.append(f"  Warnings:         {len(warnings)} skipped path(s)")
        lines.append("")

        for index, group in enumerate(shown, start=1):
            reclaim_str = format_bytes(group["reclaimable_bytes"])
            each_str = format_bytes(group["bytes_each"])
            short_hash = group["sha256"][:12]
            lines.append(
                f"{index}. Reclaimable {reclaim_str} — "
                f"{len(group['files'])} copies × {each_str} [sha256: {short_hash}]"
            )
            for rel_path in group["files"]:
                lines.append(f"   - {rel_path}")
            lines.append("")

        lines.append("Note: Read-only scan; no files were modified or deleted.")

    if warnings:
        lines.append("")
        lines.append("Warnings:")
        for warning in warnings:
            lines.append(f"  - {warning}")

    return "\n".join(lines)


def _render_zip_report(result):
    lines = []
    if result["extra_files"]:
        lines.append(
            f"ZIP verification failed: {result['verified_files']} archive file(s) matched, "
            f"but found {len(result['extra_files'])} extra file(s) not in archive:"
        )
        for rel_path in result["extra_files"]:
            lines.append(f"  - {rel_path}")
    else:
        lines.append(
            f"ZIP verification passed: {result['verified_files']} file(s) matched."
        )
        if result["skipped_macos_metadata"]:
            lines.append(
                f"Skipped {result['skipped_macos_metadata']} macOS metadata entry/entries."
            )
    return "\n".join(lines)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="mac-duplicate-finder",
        description=(
            "Read-only SHA-256 duplicate file finder and ZIP extraction verifier "
            "(zero external dependencies)."
        ),
    )
    parser.add_argument(
        "directory",
        type=Path,
        help="Target directory to scan for duplicates or verify against --zip.",
    )
    parser.add_argument(
        "--zip",
        type=Path,
        help="Verify extracted files in directory against this ZIP archive.",
    )
    parser.add_argument(
        "--min-bytes",
        type=int,
        default=65536,
        help="Minimum file size in bytes for duplicate scan (default: 65536).",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="PATTERN",
        help="Glob or file/folder name to exclude in duplicate scan (repeatable).",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=None,
        metavar="N",
        help="Limit output to the top N duplicate groups by reclaimable space.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output structured JSON instead of a human-readable report.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Fail immediately on unreadable paths or files modified during scan.",
    )
    parser.add_argument(
        "--ignore-macos-metadata",
        action="store_true",
        help="In --zip mode, ignore macOS Finder metadata (__MACOSX/, ._*, .DS_Store).",
    )
    parser.add_argument(
        "--check-extra",
        action="store_true",
        help="In --zip mode, also fail and report extra files in directory not in the ZIP.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def _configure_stdio():
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def main(argv=None):
    _configure_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.directory.is_dir() or args.directory.is_symlink():
        parser.error("directory must be an existing non-symlink directory")
    if args.min_bytes < 0:
        parser.error("--min-bytes must be non-negative")
    if args.top is not None and args.top < 1:
        parser.error("--top must be a positive integer")
    if not args.zip and (args.ignore_macos_metadata or args.check_extra):
        parser.error("--ignore-macos-metadata and --check-extra require --zip")

    try:
        if args.zip:
            result = verify_zip(
                args.zip,
                args.directory,
                ignore_macos_metadata=args.ignore_macos_metadata,
                check_extra=args.check_extra,
            )
            if args.json:
                print(json.dumps(result, ensure_ascii=False, indent=2))
            else:
                output = _render_zip_report(result)
                stream = sys.stderr if result["extra_files"] else sys.stdout
                print(output, file=stream)
            if result["extra_files"]:
                raise SystemExit(1)
        else:
            result = scan_duplicates(
                args.directory,
                args.min_bytes,
                exclude=args.exclude,
                strict=args.strict,
            )
            if args.json:
                shown = (
                    result["groups"][: args.top]
                    if args.top is not None
                    else result["groups"]
                )
                payload = {
                    "summary": {
                        **result["summary"],
                        "displayed_groups": len(shown),
                    },
                    "groups": shown,
                    "warnings": result["warnings"],
                }
                print(json.dumps(payload, ensure_ascii=False, indent=2))
            else:
                print(_render_duplicate_report(result, args.directory, top=args.top))
    except KeyboardInterrupt:
        print("Error: Interrupted.", file=sys.stderr)
        raise SystemExit(130)
    except (ValueError, RuntimeError, OSError, zipfile.BadZipFile) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
