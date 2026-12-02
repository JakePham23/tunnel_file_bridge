"""Source recognition, deterministic manifest fingerprinting, hash caching, and delta diffing."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import secrets
import threading
import zlib
from pathlib import Path
from typing import Any

from .config import DEFAULT_IGNORES, INCOMPRESSIBLE_EXTENSIONS, STATE_DIR_NAME, TINY_FILE_THRESHOLD


def sha256_file(path: Path, buf_size: int = 1024 * 1024) -> str:
    """Stream-hash a file with SHA-256 without loading it into RAM."""
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(buf_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def load_ignore_patterns(root_dir: Path) -> list[str]:
    """Combine default ignore patterns with optional .bridgeignore in root_dir."""
    patterns = list(DEFAULT_IGNORES)
    ignore_file = root_dir / ".bridgeignore"
    if ignore_file.is_file():
        try:
            for line in ignore_file.read_text(encoding="utf-8").splitlines():
                stripped = line.strip()
                if stripped and not stripped.startswith("#"):
                    patterns.append(stripped)
        except OSError:
            pass
    return patterns


def _is_ignored(rel_posix: str, name: str, patterns: list[str]) -> bool:
    for pat in patterns:
        if fnmatch.fnmatch(name, pat) or fnmatch.fnmatch(rel_posix, pat):
            return True
    return False


def is_compressible(path: Path, size: int | None = None) -> bool:
    """Heuristically decide whether a file benefits from transport compression."""
    lower = path.name.lower()
    for ext in INCOMPRESSIBLE_EXTENSIONS:
        if lower.endswith(ext):
            return False
    file_size = size if size is not None else path.stat().st_size
    if file_size <= 64 * 1024:
        return True
    try:
        with path.open("rb") as f:
            sample = f.read(32 * 1024)
        if not sample:
            return False
        compressed = zlib.compress(sample, level=1)
        return (len(compressed) / len(sample)) < 0.92
    except OSError:
        return False


class FileHashCache:
    """Persistent (rel_path -> {size, mtime_ns, sha256}) cache under .bridge_state/."""

    def __init__(self, root_dir: Path) -> None:
        self._state_dir = root_dir / STATE_DIR_NAME
        self._cache_path = self._state_dir / "hash_cache.json"
        self._lock = threading.Lock()
        self._entries: dict[str, dict[str, Any]] = {}
        self._dirty = False
        self._load()

    def _load(self) -> None:
        if not self._cache_path.is_file():
            return
        try:
            raw = json.loads(self._cache_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                self._entries = raw
        except (OSError, json.JSONDecodeError):
            self._entries = {}

    def get_or_hash(self, rel_posix: str, full_path: Path, size: int, mtime_ns: int) -> str:
        with self._lock:
            cached = self._entries.get(rel_posix)
            if (
                cached
                and cached.get("size") == size
                and cached.get("mtime_ns") == mtime_ns
                and isinstance(cached.get("sha256"), str)
            ):
                return cached["sha256"]

        digest = sha256_file(full_path)
        with self._lock:
            self._entries[rel_posix] = {"size": size, "mtime_ns": mtime_ns, "sha256": digest}
            self._dirty = True
        return digest

    def save(self) -> None:
        with self._lock:
            if not self._dirty:
                return
            self._state_dir.mkdir(parents=True, exist_ok=True)
            tmp = self._state_dir / f"hash_cache.{secrets.token_hex(4)}.tmp"
            tmp.write_text(json.dumps(self._entries, sort_keys=True), encoding="utf-8")
            os.replace(tmp, self._cache_path)
            self._dirty = False


def scan_source_manifest(root_dir: Path, include_hashes: bool = True) -> dict[str, Any]:
    """Scan root_dir deterministically and classify the source profile & recommended mode."""
    root_real = root_dir.resolve()
    patterns = load_ignore_patterns(root_real)
    cache = FileHashCache(root_real) if include_hashes else None

    files: list[dict[str, Any]] = []
    total_bytes = 0
    small_count = 0

    for dirpath, dirnames, filenames in os.walk(root_real, followlinks=False):
        rel_dir = Path(dirpath).relative_to(root_real)
        # Prune ignored directories and symlinks in-place
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            full_d = Path(dirpath) / d
            if full_d.is_symlink():
                continue
            rel_d = (rel_dir / d).as_posix() if rel_dir != Path(".") else d
            if not _is_ignored(rel_d, d, patterns):
                kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            full_f = Path(dirpath) / fname
            if full_f.is_symlink():
                continue
            rel_f = (rel_dir / fname).as_posix() if rel_dir != Path(".") else fname
            if _is_ignored(rel_f, fname, patterns):
                continue
            try:
                st = full_f.stat()
            except OSError:
                continue
            size = int(st.st_size)
            mtime_ns = int(st.st_mtime_ns)
            digest = cache.get_or_hash(rel_f, full_f, size, mtime_ns) if cache else ""
            if size < TINY_FILE_THRESHOLD:
                small_count += 1
            total_bytes += size
            files.append(
                {
                    "rel_path": rel_f,
                    "size": size,
                    "mtime_ns": mtime_ns,
                    "sha256": digest,
                    "compressible": is_compressible(full_f, size=size),
                }
            )

    if cache:
        cache.save()

    files.sort(key=lambda item: item["rel_path"])

    manifest_hasher = hashlib.sha256()
    for item in files:
        manifest_hasher.update(f"{item['rel_path']}\0{item['size']}\0{item['sha256']}\n".encode("utf-8"))
    manifest_hash = manifest_hasher.hexdigest()

    file_count = len(files)
    if file_count == 0:
        profile = "empty"
        recommended_mode = "parallel_chunks"
    elif small_count == file_count or (file_count >= 5 and (small_count / file_count) >= 0.7):
        profile = "many_small_files"
        recommended_mode = "tar_batch"
    elif small_count == 0:
        profile = "large_binary"
        recommended_mode = "parallel_chunks"
    else:
        profile = "mixed"
        recommended_mode = "hybrid_sync"

    return {
        "file_count": file_count,
        "total_bytes": total_bytes,
        "manifest_hash": manifest_hash,
        "source_profile": profile,
        "recommended_mode": recommended_mode,
        "files": files,
    }


def summarize_manifest(manifest: dict[str, Any]) -> dict[str, Any]:
    """Return compact manifest summary suitable for handshake exchange."""
    return {
        "file_count": manifest["file_count"],
        "total_bytes": manifest["total_bytes"],
        "manifest_hash": manifest["manifest_hash"],
        "source_profile": manifest["source_profile"],
        "recommended_mode": manifest["recommended_mode"],
    }


def diff_manifests(source_manifest: dict[str, Any], target_manifest: dict[str, Any]) -> dict[str, Any]:
    """Compute delta between source and target manifests without deleting target-only files."""
    target_map = {item["rel_path"]: item for item in target_manifest.get("files", [])}
    source_map = {item["rel_path"]: item for item in source_manifest.get("files", [])}

    to_transfer_small: list[dict[str, Any]] = []
    to_transfer_large: list[dict[str, Any]] = []
    unchanged: list[dict[str, Any]] = []

    for rel_path in sorted(source_map):
        src_item = source_map[rel_path]
        dst_item = target_map.get(rel_path)
        if dst_item and dst_item.get("size") == src_item.get("size") and dst_item.get("sha256") == src_item.get("sha256"):
            unchanged.append(src_item)
        elif src_item["size"] < TINY_FILE_THRESHOLD:
            to_transfer_small.append(src_item)
        else:
            to_transfer_large.append(src_item)

    remote_only = [target_map[p] for p in sorted(target_map) if p not in source_map]

    return {
        "in_sync": (len(to_transfer_small) == 0 and len(to_transfer_large) == 0),
        "to_transfer_small": to_transfer_small,
        "to_transfer_large": to_transfer_large,
        "unchanged": unchanged,
        "remote_only": remote_only,
        "transfer_bytes": sum(f["size"] for f in to_transfer_small) + sum(f["size"] for f in to_transfer_large),
    }
