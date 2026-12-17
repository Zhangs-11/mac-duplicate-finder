import argparse
import hashlib
import json
import os
import stat
import zipfile
from collections import defaultdict
from pathlib import Path, PurePosixPath


def digest(stream):
    return hashlib.file_digest(stream, "sha256").hexdigest()


def disk_hash(path):
    before = path.stat()
    with path.open("rb") as stream:
        result = digest(stream)
    after = path.stat()
    if (
        not os.path.samestat(before, after)
        or before.st_size != after.st_size
        or before.st_mtime_ns != after.st_mtime_ns
    ):
        raise RuntimeError("扫描中内容发生变化")
    return result


def duplicates(root, minimum):
    groups = defaultdict(list)
    seen = set()

    def fail(error):
        raise error

    for folder, _, names in os.walk(root, onerror=fail):
        for name in names:
            path = Path(folder) / name
            info = path.lstat()
            inode = (info.st_dev, info.st_ino)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_size < minimum
                or inode in seen
            ):
                continue
            seen.add(inode)
            groups[info.st_size].append(path)
    for size, paths in sorted(groups.items(), reverse=True):
        if len(paths) < 2:
            continue
        hashes = defaultdict(list)
        for path in paths:
            hashes[disk_hash(path)].append(str(path.relative_to(root)))
        for key, names in hashes.items():
            if len(names) > 1:
                yield {"sha256": key, "bytes_each": size, "files": sorted(names)}


def verify(archive, root):
    seen = set()
    with zipfile.ZipFile(archive) as package:
        for info in package.infolist():
            name = PurePosixPath(info.filename)
            if (
                name.is_absolute()
                or ".." in name.parts
                or "\\" in info.filename
                or stat.S_ISLNK(info.external_attr >> 16)
            ):
                raise ValueError("不支持非安全路径或软链接")
            if info.is_dir():
                continue
            path = root
            for part in name.parts:
                path = path / part
                if path.is_symlink():
                    raise ValueError("目录中包含软链接")
            if not path.is_file() or path.stat().st_size != info.file_size:
                raise ValueError(f"缺少文件或大小不同 {name!r}")
            inode = (path.stat().st_dev, path.stat().st_ino)
            if inode in seen:
                raise ValueError("多个成员对应同一个文件")
            seen.add(inode)
            with package.open(info) as stream:
                if digest(stream) != disk_hash(path):
                    raise ValueError(f"内容不同 {name!r}")
    if not seen:
        raise ValueError("压缩包无普通文件")
    return len(seen)


def main():
    parser = argparse.ArgumentParser(
        description="用 SHA-256 检查重复文件或 ZIP 解压结果"
    )
    parser.add_argument("directory", type=Path)
    parser.add_argument("--zip", type=Path)
    parser.add_argument("--min-bytes", type=int, default=65536)
    args = parser.parse_args()
    if not args.directory.is_dir() or args.directory.is_symlink() or args.min_bytes < 0:
        parser.error("请选择实际目录和非负大小")
    if args.zip:
        print("内容匹配的成员数", verify(args.zip, args.directory))
    else:
        print(
            json.dumps(
                list(duplicates(args.directory, args.min_bytes)),
                ensure_ascii=False,
                indent=2,
            )
        )


if __name__ == "__main__":
    main()
