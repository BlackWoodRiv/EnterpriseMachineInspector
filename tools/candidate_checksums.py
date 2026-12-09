"""Generate or verify SHA-256 metadata for explicitly named release artifacts."""

import argparse
from contextlib import contextmanager, ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

MAX_FILES = 128
MAX_FILE_BYTES = 2 * 1024**3
MAX_TOTAL_BYTES = 8 * 1024**3
MAX_MANIFEST_BYTES = 64 * 1024
CHUNK_BYTES = 1024 * 1024
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
HASH = re.compile(r"[0-9a-f]{64}")
DEVICES = {"CON", "PRN", "AUX", "NUL"} | {
    f"{family}{number}" for family in ("COM", "LPT") for number in range(10)
}


def safe_names(names):
    if not 1 <= len(names) <= MAX_FILES:
        raise ValueError("Invalid artifact count")
    seen = set()
    for name in names:
        if (not isinstance(name, str) or not NAME.fullmatch(name) or
                name.endswith(".") or name.split(".", 1)[0].upper() in DEVICES or
                name.casefold() in seen):
            raise ValueError("Invalid or duplicate artifact name")
        seen.add(name.casefold())
    return sorted(names)


def plain_file(info):
    return stat.S_ISREG(info.st_mode) and not reparse(info)


def reparse(info):
    return bool(getattr(info, "st_file_attributes", 0) &
                getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))


def identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def same_path_entry(path_info, opened_info, *, compare_times):
    if not os.path.samestat(path_info, opened_info) or path_info.st_size != opened_info.st_size:
        return False
    if compare_times:
        return identity(path_info) == identity(opened_info)
    # Windows path metadata can lag the opened handle. Compare write-time
    # stability on that same handle and deny writer sharing while reading.
    return opened_info.st_ino != 0


def open_windows_file(path):
    # OPEN_REPARSE_POINT opens the final entry itself instead of following it.
    import ctypes
    from ctypes import wintypes
    import msvcrt

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                       wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    create.restype = wintypes.HANDLE
    close = kernel.CloseHandle
    close.argtypes = [wintypes.HANDLE]
    handle = create(os.fspath(path), 0x80000000, 1, None, 3, 0x00200000, None)
    if handle == ctypes.c_void_p(-1).value:
        raise OSError("Artifact could not be opened safely")
    try:
        return msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except BaseException:
        close(handle)
        raise


@contextmanager
def directory_root(path):
    before = path.lstat()
    if not stat.S_ISDIR(before.st_mode) or reparse(before):
        raise ValueError("Expected a regular artifact directory")
    with ExitStack() as stack:
        fd = None
        if os.name != "nt":
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            stack.callback(os.close, fd)
            if not os.path.samestat(before, os.fstat(fd)):
                raise ValueError("Artifact directory changed")
        yield (path, fd, before)


def hash_entry(root, name, limit):
    path, dir_fd, directory_stat = root
    if dir_fd is None:
        current_dir = path.lstat()
        if reparse(current_dir) or not os.path.samestat(directory_stat, current_dir):
            raise ValueError("Artifact directory changed")
        entry = path / name
        before = entry.lstat()
    else:
        entry = name
        before = os.stat(entry, dir_fd=dir_fd, follow_symlinks=False)
    if not plain_file(before) or not 0 <= before.st_size <= limit:
        raise ValueError("Artifact is not a bounded regular file")
    if dir_fd is None:
        fd = open_windows_file(entry)
    else:
        fd = os.open(entry, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not plain_file(opened) or not same_path_entry(before, opened, compare_times=dir_fd is not None):
            raise ValueError("Artifact changed before hashing")
        digest = hashlib.sha256()
        size = 0
        while block := stream.read(min(CHUNK_BYTES, limit - size + 1)):
            size += len(block)
            if size > limit:
                raise ValueError("Artifact size limit exceeded")
            digest.update(block)
        if size != opened.st_size or identity(opened) != identity(os.fstat(stream.fileno())):
            raise ValueError("Artifact changed during hashing")
        if dir_fd is None:
            current_dir = path.lstat()
            current = entry.lstat()
            if reparse(current_dir) or not os.path.samestat(directory_stat, current_dir):
                raise ValueError("Artifact directory changed")
        else:
            current = os.stat(entry, dir_fd=dir_fd, follow_symlinks=False)
        if not plain_file(current) or not same_path_entry(current, opened, compare_times=dir_fd is not None):
            raise ValueError("Artifact was replaced")
    return {"name": name, "size": size, "sha256": digest.hexdigest()}


def build_manifest(directory, names):
    names = safe_names(names)
    entries = []
    remaining = MAX_TOTAL_BYTES
    with directory_root(directory) as root:
        for name in names:
            record = hash_entry(root, name, min(remaining, MAX_FILE_BYTES))
            entries.append(record)
            remaining -= record["size"]
    return {"schema_version": 1, "artifacts": entries}


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate manifest field")
        result[key] = value
    return result


def read_manifest(stream):
    raw = stream.read(MAX_MANIFEST_BYTES + 1)
    if len(raw) > MAX_MANIFEST_BYTES:
        raise ValueError("Manifest byte limit exceeded")
    data = json.loads(raw, object_pairs_hook=unique_object)
    if (not isinstance(data, dict) or data.keys() != {"schema_version", "artifacts"} or
            type(data["schema_version"]) is not int or data["schema_version"] != 1 or
            not isinstance(data["artifacts"], list)):
        raise ValueError("Invalid manifest schema")
    entries = data["artifacts"]
    if not 1 <= len(entries) <= MAX_FILES:
        raise ValueError("Invalid artifact count")
    total = 0
    for entry in entries:
        if (not isinstance(entry, dict) or entry.keys() != {"name", "size", "sha256"} or
                type(entry["size"]) is not int or not 0 <= entry["size"] <= MAX_FILE_BYTES or
                not isinstance(entry["sha256"], str) or not HASH.fullmatch(entry["sha256"])):
            raise ValueError("Invalid manifest entry")
        total += entry["size"]
    if total > MAX_TOTAL_BYTES:
        raise ValueError("Manifest artifact size limit exceeded")
    safe_names([entry["name"] for entry in entries])
    data["artifacts"] = sorted(entries, key=lambda entry: entry["name"])
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     epilog="Checksums do not prove origin or authenticity.")
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create", help="Write metadata to stdout")
    verify = commands.add_parser("verify", help="Read metadata from stdin")
    for command in (create, verify):
        command.add_argument("--directory", type=Path, required=True)
    create.add_argument("names", metavar="NAME", nargs="+")
    args = parser.parse_args()
    try:
        if args.command == "create":
            result = build_manifest(args.directory, args.names)
        else:
            expected = read_manifest(sys.stdin.buffer)
            actual = build_manifest(args.directory, [entry["name"] for entry in expected["artifacts"]])
            if expected != actual:
                print("Artifact size or SHA-256 does not match.", file=sys.stderr)
                return 1
            result = {"verified": len(actual["artifacts"])}
        print(json.dumps(result, indent=2))
    except (OSError, ValueError, RecursionError):
        print("Invalid metadata or inaccessible, unsafe, oversized, or changed artifact.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
