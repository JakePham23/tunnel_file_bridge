"""Atomic file replacement, resumable chunked upload staging, and verified tar batching."""

from __future__ import annotations

import hashlib
import io
import json
import math
import os
import secrets
import shutil
import sys
import tarfile
import threading
import time
from pathlib import Path
from typing import Any

from .config import MAX_CLOUDFLARE_CHUNK_SIZE, TMP_DIR_NAME
from .manifest import sha256_file
from .security import safe_resolve_path, validate_tar_member


def atomic_replace(src: Path, dst: Path, retries: int = 8) -> None:
    """Atomically replace dst with src, retrying transient Windows sharing/AV locks."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    delay = 0.05
    for attempt in range(retries):
        try:
            os.replace(src, dst)
            return
        except PermissionError as exc:
            winerr = getattr(exc, "winerror", None)
            if winerr in (5, 32) and attempt < retries - 1:
                time.sleep(delay)
                delay = min(delay * 2.0, 1.6)
                continue
            raise
        except OSError as exc:
            winerr = getattr(exc, "winerror", None)
            if winerr in (5, 32) and attempt < retries - 1:
                time.sleep(delay)
                delay = min(delay * 2.0, 1.6)
                continue
            raise


class UploadSessionManager:
    """Manages deterministic resumable chunked uploads and async atomic commits."""

    def __init__(self, root_dir: Path) -> None:
        self._root_dir = root_dir.resolve()
        self._tmp_root = self._root_dir / TMP_DIR_NAME
        self._tmp_root.mkdir(parents=True, exist_ok=True)
        self._global_lock = threading.Lock()
        self._session_locks: dict[str, threading.Lock] = {}

    def _get_lock(self, upload_id: str) -> threading.Lock:
        with self._global_lock:
            lock = self._session_locks.get(upload_id)
            if lock is None:
                lock = threading.Lock()
                self._session_locks[upload_id] = lock
            return lock

    def _session_dir(self, upload_id: str) -> Path:
        if not upload_id.isalnum():
            raise ValueError("Invalid upload_id.")
        return self._tmp_root / upload_id

    def _load_meta(self, upload_id: str) -> dict[str, Any]:
        meta_path = self._session_dir(upload_id) / "meta.json"
        if not meta_path.is_file():
            raise FileNotFoundError(f"Unknown upload_id: {upload_id}")
        return json.loads(meta_path.read_text(encoding="utf-8"))

    def _save_meta(self, upload_id: str, meta: dict[str, Any]) -> None:
        sdir = self._session_dir(upload_id)
        sdir.mkdir(parents=True, exist_ok=True)
        tmp = sdir / f"meta.{secrets.token_hex(4)}.tmp"
        tmp.write_text(json.dumps(meta, sort_keys=True), encoding="utf-8")
        atomic_replace(tmp, sdir / "meta.json")

    def init_upload(
        self,
        rel_path: str,
        total_size: int,
        file_sha256: str,
        chunk_size: int,
    ) -> dict[str, Any]:
        normalized_rel, _ = safe_resolve_path(self._root_dir, rel_path)
        if total_size < 0:
            raise ValueError("total_size must be >= 0")
        if chunk_size <= 0 or chunk_size > MAX_CLOUDFLARE_CHUNK_SIZE:
            raise ValueError(f"chunk_size must be between 1 and {MAX_CLOUDFLARE_CHUNK_SIZE} bytes.")
        if not file_sha256 or len(file_sha256) != 64:
            raise ValueError("file_sha256 must be a 64-char hex SHA-256 digest.")

        total_chunks = 0 if total_size == 0 else math.ceil(total_size / chunk_size)
        upload_id = hashlib.sha256(
            f"{normalized_rel}\0{total_size}\0{file_sha256}\0{chunk_size}".encode("utf-8")
        ).hexdigest()[:24]

        lock = self._get_lock(upload_id)
        with lock:
            sdir = self._session_dir(upload_id)
            meta_file = sdir / "meta.json"
            if meta_file.is_file():
                meta = self._load_meta(upload_id)
                existing: list[int] = []
                for idx in sorted(set(meta.get("received_chunks", []))):
                    if (sdir / f"{idx}.chunk").is_file():
                        existing.append(idx)
                meta["received_chunks"] = existing
                if meta.get("state") == "failed":
                    meta["state"] = "uploading"
                    meta["error"] = None
                self._save_meta(upload_id, meta)
            else:
                meta = {
                    "upload_id": upload_id,
                    "rel_path": normalized_rel,
                    "total_size": total_size,
                    "file_sha256": file_sha256,
                    "chunk_size": chunk_size,
                    "total_chunks": total_chunks,
                    "received_chunks": [],
                    "state": "uploading",
                    "error": None,
                }
                self._save_meta(upload_id, meta)

        return {
            "upload_id": upload_id,
            "rel_path": normalized_rel,
            "total_chunks": total_chunks,
            "chunk_size": chunk_size,
            "existing_chunks": meta["received_chunks"],
            "state": meta["state"],
        }

    def save_chunk(self, upload_id: str, idx: int, data: bytes, expected_sha256: str) -> dict[str, Any]:
        actual_sha256 = hashlib.sha256(data).hexdigest()
        if not expected_sha256 or actual_sha256 != expected_sha256.lower():
            raise ValueError("chunk_checksum_mismatch")

        lock = self._get_lock(upload_id)
        with lock:
            meta = self._load_meta(upload_id)
            if idx < 0 or idx >= int(meta["total_chunks"]):
                raise ValueError(f"Chunk index {idx} out of range (0..{meta['total_chunks'] - 1}).")
            expected_len = (
                int(meta["total_size"]) - idx * int(meta["chunk_size"])
                if idx == int(meta["total_chunks"]) - 1
                else int(meta["chunk_size"])
            )
            if len(data) != expected_len:
                raise ValueError(f"Chunk {idx} size mismatch: expected {expected_len}, got {len(data)}.")

            sdir = self._session_dir(upload_id)
            tmp_chunk = sdir / f"{idx}.chunk.{secrets.token_hex(4)}.tmp"
            tmp_chunk.write_bytes(data)
            atomic_replace(tmp_chunk, sdir / f"{idx}.chunk")

            received = set(meta.get("received_chunks", []))
            received.add(idx)
            meta["received_chunks"] = sorted(received)
            self._save_meta(upload_id, meta)

            return {
                "upload_id": upload_id,
                "chunk_index": idx,
                "received_count": len(meta["received_chunks"]),
                "total_chunks": meta["total_chunks"],
            }

    def _finalize_upload(self, upload_id: str) -> None:
        lock = self._get_lock(upload_id)
        try:
            with lock:
                meta = self._load_meta(upload_id)
                rel_path = meta["rel_path"]
                total_size = int(meta["total_size"])
                expected_sha256 = meta["file_sha256"]
                total_chunks = int(meta["total_chunks"])
                sdir = self._session_dir(upload_id)

            _, dest_path = safe_resolve_path(self._root_dir, rel_path)
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            part_path = dest_path.parent / f".{dest_path.name}.{upload_id}.part"

            hasher = hashlib.sha256()
            written = 0
            with part_path.open("wb") as out_f:
                for idx in range(total_chunks):
                    chunk_file = sdir / f"{idx}.chunk"
                    with chunk_file.open("rb") as in_f:
                        while True:
                            buf = in_f.read(1024 * 1024)
                            if not buf:
                                break
                            out_f.write(buf)
                            hasher.update(buf)
                            written += len(buf)
                out_f.flush()
                os.fsync(out_f.fileno())

            actual_sha256 = hasher.hexdigest()
            if written != total_size or actual_sha256 != expected_sha256:
                try:
                    part_path.unlink(missing_ok=True)
                except OSError:
                    pass
                raise ValueError(
                    f"Whole-file verification failed: size={written}/{total_size}, sha256={actual_sha256}/{expected_sha256}"
                )

            atomic_replace(part_path, dest_path)

            with lock:
                meta = self._load_meta(upload_id)
                meta["state"] = "completed"
                meta["error"] = None
                self._save_meta(upload_id, meta)

            # Remove temporary chunk directory after successful atomic commit
            for p in sdir.glob("*.chunk"):
                p.unlink(missing_ok=True)
        except Exception as exc:
            with lock:
                try:
                    meta = self._load_meta(upload_id)
                    meta["state"] = "failed"
                    meta["error"] = str(exc)
                    self._save_meta(upload_id, meta)
                except Exception:
                    pass

    def start_commit(self, upload_id: str, sync_wait_sec: float = 2.0) -> dict[str, Any]:
        lock = self._get_lock(upload_id)
        with lock:
            meta = self._load_meta(upload_id)
            if meta.get("state") == "completed":
                return self.get_status(upload_id)

            total_chunks = int(meta["total_chunks"])
            sdir = self._session_dir(upload_id)
            missing = [i for i in range(total_chunks) if not (sdir / f"{i}.chunk").is_file()]
            if missing:
                raise RuntimeError(f"Missing chunks before commit: {missing[:10]}")

            if meta.get("state") != "committing":
                meta["state"] = "committing"
                meta["error"] = None
                self._save_meta(upload_id, meta)
                t = threading.Thread(target=self._finalize_upload, args=(upload_id,), daemon=True)
                t.start()

        deadline = time.monotonic() + sync_wait_sec
        while time.monotonic() < deadline:
            status = self.get_status(upload_id)
            if status["state"] in ("completed", "failed"):
                return status
            time.sleep(0.05)
        return self.get_status(upload_id)

    def get_status(self, upload_id: str) -> dict[str, Any]:
        lock = self._get_lock(upload_id)
        with lock:
            meta = self._load_meta(upload_id)
            return {
                "upload_id": meta["upload_id"],
                "rel_path": meta["rel_path"],
                "state": meta["state"],
                "received_count": len(meta.get("received_chunks", [])),
                "total_chunks": meta["total_chunks"],
                "total_size": meta["total_size"],
                "file_sha256": meta["file_sha256"],
                "error": meta.get("error"),
            }


def _compress_tar_bytes(raw_tar: bytes, compression: str) -> bytes:
    if compression == "none":
        return raw_tar
    if compression == "gzip":
        import gzip

        return gzip.compress(raw_tar, compresslevel=1)
    if compression == "zstd":
        if sys.version_info >= (3, 14):
            import compression.zstd as zstd_mod  # type: ignore

            return zstd_mod.compress(raw_tar)
        import zstandard as zstd_pkg  # type: ignore

        return zstd_pkg.ZstdCompressor(level=3).compress(raw_tar)
    raise ValueError(f"Unsupported compression: {compression}")


def _decompress_tar_bytes(archive_bytes: bytes, compression: str) -> bytes:
    if compression == "none":
        return archive_bytes
    if compression == "gzip":
        import gzip

        return gzip.decompress(archive_bytes)
    if compression == "zstd":
        if sys.version_info >= (3, 14):
            import compression.zstd as zstd_mod  # type: ignore

            return zstd_mod.decompress(archive_bytes)
        import zstandard as zstd_pkg  # type: ignore

        return zstd_pkg.ZstdDecompressor().decompress(archive_bytes)
    raise ValueError(f"Unsupported compression: {compression}")


class TarBatchHelper:
    """Packs and verifies bounded batches of small files into tar+gzip/zstd archives."""

    MANIFEST_ENTRY = "__bridge_batch_manifest__.json"

    @classmethod
    def pack_files_to_tar_bytes(
        cls,
        root_dir: Path,
        rel_paths: list[str],
        compression: str = "gzip",
    ) -> tuple[bytes, str]:
        root_real = root_dir.resolve()
        tar_buf = io.BytesIO()
        batch_manifest: dict[str, dict[str, Any]] = {}

        with tarfile.open(fileobj=tar_buf, mode="w") as tf:
            for rel_p in rel_paths:
                norm_rel, full_path = safe_resolve_path(root_real, rel_p)
                if not full_path.is_file():
                    raise FileNotFoundError(f"Missing file for tar batch: {norm_rel}")
                st = full_path.stat()
                digest = sha256_file(full_path)
                batch_manifest[norm_rel] = {"size": int(st.st_size), "sha256": digest}
                tf.add(full_path, arcname=norm_rel, recursive=False)

            manifest_bytes = json.dumps(batch_manifest, sort_keys=True).encode("utf-8")
            info = tarfile.TarInfo(name=cls.MANIFEST_ENTRY)
            info.size = len(manifest_bytes)
            info.mtime = int(time.time())
            tf.addfile(info, io.BytesIO(manifest_bytes))

        compressed = _compress_tar_bytes(tar_buf.getvalue(), compression)
        batch_sha256 = hashlib.sha256(compressed).hexdigest()
        return compressed, batch_sha256

    @classmethod
    def unpack_tar_bytes_verified(
        cls,
        root_dir: Path,
        archive_bytes: bytes,
        expected_batch_sha256: str | None,
        compression: str = "gzip",
    ) -> dict[str, Any]:
        actual_batch_sha256 = hashlib.sha256(archive_bytes).hexdigest()
        if expected_batch_sha256 and actual_batch_sha256 != expected_batch_sha256.lower():
            raise ValueError("tar_batch_checksum_mismatch")

        raw_tar = _decompress_tar_bytes(archive_bytes, compression)
        root_real = root_dir.resolve()
        extracted_files: list[str] = []
        verified_bytes = 0

        with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as tf:
            members = tf.getmembers()
            # Validate all members BEFORE writing any file
            batch_manifest: dict[str, dict[str, Any]] = {}
            validated_members: list[tuple[tarfile.TarInfo, str]] = []
            for m in members:
                if m.name == cls.MANIFEST_ENTRY and m.isreg():
                    f_obj = tf.extractfile(m)
                    if f_obj is None:
                        raise ValueError("Unable to read batch manifest inside tar.")
                    batch_manifest = json.loads(f_obj.read().decode("utf-8"))
                    continue
                norm_rel = validate_tar_member(m, root_real)
                validated_members.append((m, norm_rel))

            for m, norm_rel in validated_members:
                if m.isdir():
                    if norm_rel != ".":
                        _, dir_path = safe_resolve_path(root_real, norm_rel)
                        dir_path.mkdir(parents=True, exist_ok=True)
                    continue

                _, dest_path = safe_resolve_path(root_real, norm_rel)
                dest_path.parent.mkdir(parents=True, exist_ok=True)
                part_path = dest_path.parent / f".{dest_path.name}.{secrets.token_hex(4)}.part"

                src_f = tf.extractfile(m)
                if src_f is None:
                    raise ValueError(f"Failed to read tar entry: {norm_rel}")

                hasher = hashlib.sha256()
                actual_size = 0
                with part_path.open("wb") as out_f:
                    while True:
                        buf = src_f.read(256 * 1024)
                        if not buf:
                            break
                        out_f.write(buf)
                        hasher.update(buf)
                        actual_size += len(buf)
                    out_f.flush()
                    os.fsync(out_f.fileno())

                expected_info = batch_manifest.get(norm_rel)
                if expected_info:
                    if actual_size != int(expected_info["size"]) or hasher.hexdigest() != expected_info["sha256"]:
                        part_path.unlink(missing_ok=True)
                        raise ValueError(f"Per-file tar verification failed for {norm_rel}")

                atomic_replace(part_path, dest_path)
                extracted_files.append(norm_rel)
                verified_bytes += actual_size

        return {
            "extracted_count": len(extracted_files),
            "verified_bytes": verified_bytes,
            "files": extracted_files,
            "batch_sha256": actual_batch_sha256,
        }
