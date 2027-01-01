"""Offline model snapshot verification. Never import or execute a model."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys

MAX_MANIFEST = 2 * 1024 * 1024
MAX_INDEX = 16 * 1024 * 1024
MAX_METADATA = 64 * 1024 * 1024
MAX_FILE = 1024**4  # 1 TiB declared per weight shard
MAX_FILES = 4096
MAX_DEPTH = 8
MAX_TENSORS = 200_000
HEX40 = re.compile(r"[0-9a-f]{40}\Z")
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
SEGMENT = re.compile(r"[A-Za-z0-9_.-]{1,128}\Z")
FLAGS = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK


class VerificationError(Exception):
    """Validation failure, with no payload or credential contents in messages."""


def strict_json(data: bytes):
    def pairs(items):
        result = {}
        for key, val in items:
            if key in result:
                raise VerificationError("duplicate JSON key")
            result[key] = val
        return result

    def bad_constant(_):
        raise VerificationError("nonfinite JSON constant")

    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=pairs, parse_constant=bad_constant)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise VerificationError("invalid JSON") from exc


def safe_name(name) -> str:
    if not isinstance(name, str) or len(name) > MAX_DEPTH * 129:
        raise VerificationError("invalid manifest path")
    parts = name.split("/")
    if not 1 <= len(parts) <= MAX_DEPTH or any(
        part in ("", ".", "..") or not SEGMENT.fullmatch(part) for part in parts
    ):
        raise VerificationError("invalid manifest path")
    return name


def matches(value, pattern):
    return isinstance(value, str) and bool(pattern.fullmatch(value))


def manifest_schema(raw):
    if not isinstance(raw, dict) or set(raw) != {"schema", "revision", "index", "files"}:
        raise VerificationError("unsupported manifest shape")
    if type(raw["schema"]) is not int or raw["schema"] != 1 or not matches(raw["revision"], HEX40):
        raise VerificationError("invalid schema or revision")
    index = safe_name(raw["index"])
    files = raw["files"]
    if not isinstance(files, dict) or not 1 <= len(files) <= MAX_FILES:
        raise VerificationError("invalid file count")
    prefixes = set()
    for name, entry in files.items():
        safe_name(name)
        if not isinstance(entry, dict) or not {"size", "sha256", "role"} <= set(entry) or set(entry) - {
            "size", "sha256", "role", "git_blob_sha1"
        }:
            raise VerificationError("invalid file record")
        # Distinguish model shards from metadata; model code is never executed.
        role = entry["role"]
        if role not in ("metadata", "weights") or (role == "weights") != name.endswith(".safetensors"):
            raise VerificationError("invalid file role")
        if role == "metadata" and name.lower().endswith((".safetensors", ".bin", ".pt", ".pth", ".gguf", ".npz")):
            raise VerificationError("unsupported weight file format or role")
        size = entry["size"]
        if type(size) is not int or not 0 <= size <= (MAX_FILE if role == "weights" else MAX_METADATA):
            raise VerificationError("invalid declared size")
        if not matches(entry["sha256"], HEX64):
            raise VerificationError("invalid SHA-256")
        if "git_blob_sha1" in entry and not matches(entry["git_blob_sha1"], HEX40):
            raise VerificationError("invalid Git blob SHA-1")
        parts = name.split("/")
        prefixes.update("/".join(parts[:i]) for i in range(1, len(parts)))
    if set(files) & prefixes:
        raise VerificationError("file and directory path conflict")
    if index not in files or not index.endswith(".json") or files[index]["role"] != "metadata" or files[index]["size"] > MAX_INDEX:
        raise VerificationError("invalid shard index reference")
    if not any(item["role"] == "weights" for item in files.values()):
        raise VerificationError("manifest contains no weight shards")
    return raw


def stable(info, after):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns,
            info.st_ctime_ns, info.st_nlink) == (
                after.st_dev, after.st_ino, after.st_mode, after.st_size, after.st_mtime_ns,
                after.st_ctime_ns, after.st_nlink)


def regular(info, maximum):
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 <= info.st_size <= maximum:
        raise VerificationError("non-regular, linked or oversized file")


def open_local_path(path, directory=False):
    """Walk caller-selected path components without following symlinks (Linux)."""
    path = os.fspath(path)
    if not isinstance(path, str) or not path or "\x00" in path or re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", path):
        raise VerificationError("invalid local path")
    parts = [part for part in path.split("/") if part not in ("", ".")]
    if any(part == ".." for part in parts):
        raise VerificationError("parent traversal in caller path")
    if not parts and not directory:
        raise VerificationError("invalid local file path")
    fd = os.open("/" if path.startswith("/") else ".", FLAGS | os.O_DIRECTORY)
    try:
        for i, part in enumerate(parts):
            flags = FLAGS | (os.O_DIRECTORY if i < len(parts)-1 or directory else 0)
            before = os.stat(part, dir_fd=fd, follow_symlinks=False)
            if flags & os.O_DIRECTORY:
                if not stat.S_ISDIR(before.st_mode):
                    raise OSError("non-directory or symbolic link")
            else:
                if stat.S_ISLNK(before.st_mode):
                    raise OSError("symbolic link")
                regular(before, MAX_MANIFEST)
            child = os.open(part, flags, dir_fd=fd)
            if not stable(before, os.fstat(child)):
                os.close(child)
                raise VerificationError("caller path changed during open")
            os.close(fd)
            fd = child
        result = fd
        fd = -1
        return result
    finally:
        if fd != -1:
            os.close(fd)


def read_manifest(path):
    # Caller selects a local manifest; reject a final symlink/FIFO/device and
    # bound bytes before parsing. No URL loading or path from the manifest here.
    fd = open_local_path(path)
    try:
        before = os.fstat(fd)
        regular(before, MAX_MANIFEST)
        with os.fdopen(os.dup(fd), "rb") as source:
            data = source.read(MAX_MANIFEST + 1)
        if len(data) != before.st_size or not stable(before, os.fstat(fd)):
            raise VerificationError("manifest changed during read")
        return manifest_schema(strict_json(data))
    finally:
        os.close(fd)


def git_blob_sha1(size, data):
    # Git's object identifier, not a replacement for SHA-256 authentication.
    return hashlib.sha1(f"blob {size}\0".encode("ascii") + data, usedforsecurity=False).hexdigest()


def standard_lfs_pointer(size, sha256):
    return f"version https://git-lfs.github.com/spec/v1\noid sha256:{sha256}\nsize {size}\n".encode("ascii")


def hash_file(parent_fd, leaf, info, record, capture):
    fd = os.open(leaf, FLAGS, dir_fd=parent_fd)
    try:
        opened = os.fstat(fd)
        regular(opened, MAX_FILE)
        if not stable(info, opened):
            raise VerificationError("file changed before verification")
        digest = hashlib.sha256()
        git_digest = hashlib.sha1(usedforsecurity=False)
        git_digest.update(f"blob {info.st_size}\0".encode("ascii"))
        collected = bytearray() if capture else None
        total = 0
        while total < info.st_size:
            chunk = os.read(fd, min(1024 * 1024, info.st_size - total))
            if not chunk:
                raise VerificationError("file truncated during verification")
            total += len(chunk)
            digest.update(chunk)
            if record["role"] == "metadata":
                git_digest.update(chunk)
            if capture:
                collected.extend(chunk)
        if os.read(fd, 1) or not stable(info, os.fstat(fd)):
            raise VerificationError("file changed during verification")
        if digest.hexdigest() != record["sha256"]:
            raise VerificationError("SHA-256 mismatch")
        if "git_blob_sha1" in record and record["role"] == "metadata" and git_digest.hexdigest() != record["git_blob_sha1"]:
            raise VerificationError("Git blob mismatch")
        return bytes(collected) if capture else None
    finally:
        os.close(fd)


def verify_index(index_bytes, files):
    index = strict_json(index_bytes)
    if not isinstance(index, dict) or not isinstance(index.get("weight_map"), dict):
        raise VerificationError("invalid shard index")
    tensor_map = index["weight_map"]
    if not 1 <= len(tensor_map) <= MAX_TENSORS:
        raise VerificationError("invalid tensor index count")
    shards = set()
    for tensor, name in tensor_map.items():
        if not isinstance(tensor, str) or not 1 <= len(tensor) <= 1024 or any(ord(c) < 32 for c in tensor):
            raise VerificationError("invalid tensor index name")
        safe_name(name)
        if name not in files or files[name]["role"] != "weights":
            raise VerificationError("index references an unknown weight shard")
        shards.add(name)
    if shards != {name for name, item in files.items() if item["role"] == "weights"}:
        raise VerificationError("shard index does not cover the manifest")
    return len(tensor_map)


def verify(root, manifest, full=False):
    """Require exact manifest inventory and verify hashes in the chosen mode."""
    if type(full) is not bool:
        raise VerificationError("invalid verification mode")
    manifest = manifest_schema(manifest)
    files = manifest["files"]
    dirs = set()
    for name in files:
        parts = name.split("/")
        dirs.update("/".join(parts[:i]) for i in range(1, len(parts)))
    # Validate declared LFS-pointer metadata without reading shard data.
    # This verifies internal consistency only, NOT the payload in metadata mode.
    for entry in files.values():
        if entry["role"] == "weights" and "git_blob_sha1" in entry:
            pointer = standard_lfs_pointer(entry["size"], entry["sha256"])
            if git_blob_sha1(len(pointer), pointer) != entry["git_blob_sha1"]:
                raise VerificationError("declared LFS pointer mismatch")
    root_fd = open_local_path(root, directory=True)
    found = set()
    index_bytes = None
    metadata_hashed = 0
    weight_hashed = 0

    def scan(directory_fd, relative):
        nonlocal index_bytes, metadata_hashed, weight_hashed
        before_dir = os.fstat(directory_fd)
        # scandir is lazy and bounded; never descend into unlisted directories.
        with os.scandir(directory_fd) as entries:
            for count, item in enumerate(entries, 1):
                if count > MAX_FILES + len(dirs):
                    raise VerificationError("too many directory entries")
                leaf = item.name
                name = safe_name(f"{relative}/{leaf}" if relative else leaf)
                info = os.stat(leaf, dir_fd=directory_fd, follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode):
                    if name not in dirs:
                        raise VerificationError("unexpected directory")
                    child = os.open(leaf, FLAGS | os.O_DIRECTORY, dir_fd=directory_fd)
                    try:
                        if not stable(info, os.fstat(child)):
                            raise VerificationError("directory changed before verification")
                        scan(child, name)
                        if not stable(info, os.fstat(child)):
                            raise VerificationError("directory changed during verification")
                    finally:
                        os.close(child)
                    continue
                if name not in files or name in found:
                    raise VerificationError("unexpected or repeated file")
                entry = files[name]
                regular(info, MAX_FILE)
                if info.st_size != entry["size"]:
                    raise VerificationError("declared file size mismatch")
                found.add(name)
                if entry["role"] == "metadata" or full:
                    data = hash_file(directory_fd, leaf, info, entry, name == manifest["index"])
                    if name == manifest["index"]:
                        index_bytes = data
                    if entry["role"] == "metadata":
                        metadata_hashed += 1
                    else:
                        weight_hashed += 1
        if not stable(before_dir, os.fstat(directory_fd)):
            raise VerificationError("directory changed during verification")

    try:
        scan(root_fd, "")
    finally:
        os.close(root_fd)
    if found != set(files) or index_bytes is None:
        raise VerificationError("missing manifest file")
    tensors = verify_index(index_bytes, files)
    weight_count = sum(item["role"] == "weights" for item in files.values())
    return {
        "status": "verified_claimed_scope",
        "revision": manifest["revision"],
        "mode": "full" if full else "metadata",
        "files_present_at_declared_size": len(found),
        "metadata_hashes_checked": metadata_hashed,
        "weight_payload_hashes_checked": weight_hashed,
        "weight_payload_hashes_not_checked": weight_count - weight_hashed,
        "index_tensor_entries": tensors,
        "model_executed": False,
        "tensor_layout_validated": False,
        "manifest_authenticity_established": False,
    }


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root", required=True, help="local snapshot directory (exact inventory)")
    p.add_argument("--manifest", required=True, help="trusted, external local manifest JSON")
    p.add_argument("--full", action="store_true", help="explicitly stream SHA-256 of all weight shards; may be slow")
    args = p.parse_args(argv)
    try:
        result = verify(args.root, read_manifest(args.manifest), args.full)
    except (VerificationError, OSError) as exc:
        # OSError text may include an arbitrary caller path; do not echo it.
        text = str(exc) if isinstance(exc, VerificationError) else "local file access failed"
        print(f"Verification failed: {text}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
