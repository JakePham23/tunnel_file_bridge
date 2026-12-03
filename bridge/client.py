"""Thread-local HTTP/1.1 pooled client with corporate proxy auth, CA bundle, and POST chunk fallback."""

from __future__ import annotations

import base64
import gzip
import hashlib
import http.client
import json
import math
import os
import random
import secrets
import ssl
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Callable

from .config import (
    DEFAULT_CHUNK_SIZE,
    DEFAULT_WORKERS,
    MAX_CLOUDFLARE_CHUNK_SIZE,
    MAX_WORKERS,
    TAR_BATCH_MAX_BYTES,
    NodeConfig,
    detect_capabilities,
)
from .manifest import diff_manifests, scan_source_manifest, sha256_file, summarize_manifest
from .security import safe_resolve_path, sign_payload, verify_payload_signature
from .storage import TarBatchHelper, atomic_replace

ProgressCallback = Callable[[int, int, str], None]

_RETRYABLE_STATUSES = frozenset({408, 422, 429, 500, 502, 503, 504, 520, 521, 522, 523, 524})


class BridgeClientError(RuntimeError):
    """Raised when a bridge operation fails after retries or verification."""


def _proxy_for_url(parsed: urllib.parse.ParseResult) -> str | None:
    host = (parsed.hostname or "").lower()
    no_proxy = os.environ.get("NO_PROXY") or os.environ.get("no_proxy") or ""
    for item in no_proxy.split(","):
        cleaned = item.strip().lower()
        if cleaned and (host == cleaned or host.endswith(f".{cleaned.lstrip('.')}")):
            return None
    if host in ("127.0.0.1", "localhost", "::1"):
        return None
    if parsed.scheme == "https":
        return os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
    return os.environ.get("HTTP_PROXY") or os.environ.get("http_proxy")


def build_proxy_tunnel_headers(proxy_parsed: urllib.parse.ParseResult) -> dict[str, str]:
    """Build Proxy-Authorization header if proxy URL contains user:password credentials."""
    if proxy_parsed.username is None:
        return {}
    user = urllib.parse.unquote(proxy_parsed.username)
    password = urllib.parse.unquote(proxy_parsed.password or "")
    token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    return {"Proxy-Authorization": f"Basic {token}"}


def build_ssl_context(ca_bundle: str | None = None, insecure: bool = False) -> ssl.SSLContext:
    """Build an SSLContext honoring custom corporate CA bundles (or SSL_CERT_FILE)."""
    if insecure:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    ca_path = ca_bundle or os.environ.get("SSL_CERT_FILE") or os.environ.get("REQUESTS_CA_BUNDLE")
    if ca_path:
        return ssl.create_default_context(cafile=ca_path)
    return ssl.create_default_context()


class _ThreadLocalPool:
    """Per-thread HTTP/HTTPS keep-alive connection pool with corporate proxy & CA support."""

    def __init__(
        self,
        base_url: str,
        timeout: float = 60.0,
        ca_bundle: str | None = None,
        insecure: bool = False,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.parsed = urllib.parse.urlparse(self.base_url)
        if self.parsed.scheme not in ("http", "https") or not self.parsed.netloc:
            raise ValueError(f"Invalid peer URL: {base_url}")
        self.timeout = timeout
        self._local = threading.local()
        self._proxy_url = _proxy_for_url(self.parsed)
        self._ssl_ctx = build_ssl_context(ca_bundle=ca_bundle, insecure=insecure)

    def _new_conn(self) -> http.client.HTTPConnection:
        target_host = self.parsed.hostname or "127.0.0.1"
        target_port = self.parsed.port or (443 if self.parsed.scheme == "https" else 80)

        if self._proxy_url:
            p = urllib.parse.urlparse(self._proxy_url)
            proxy_host = p.hostname or "127.0.0.1"
            proxy_port = p.port or (443 if p.scheme == "https" else 8080)
            tunnel_headers = build_proxy_tunnel_headers(p)
            if self.parsed.scheme == "https":
                conn = http.client.HTTPSConnection(
                    proxy_host, proxy_port, timeout=self.timeout, context=self._ssl_ctx
                )
                conn.set_tunnel(target_host, target_port, headers=tunnel_headers or None)
                return conn
            conn = http.client.HTTPConnection(proxy_host, proxy_port, timeout=self.timeout)
            conn.set_tunnel(target_host, target_port, headers=tunnel_headers or None)
            return conn

        if self.parsed.scheme == "https":
            return http.client.HTTPSConnection(
                target_host, target_port, timeout=self.timeout, context=self._ssl_ctx
            )
        return http.client.HTTPConnection(target_host, target_port, timeout=self.timeout)

    def get_conn(self) -> http.client.HTTPConnection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = self._new_conn()
            self._local.conn = conn
        return conn

    def reset_conn(self) -> None:
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
            self._local.conn = None


class BridgeClient:
    """Client for mutual peer identification and high-throughput verified transfers."""

    def __init__(
        self,
        peer_url: str,
        timeout: float = 60.0,
        max_retries: int = 5,
        ca_bundle: str | None = None,
        insecure: bool = False,
        use_post_chunks: bool = False,
    ) -> None:
        self.peer_url = peer_url.rstrip("/")
        self.pool = _ThreadLocalPool(
            self.peer_url, timeout=timeout, ca_bundle=ca_bundle, insecure=insecure
        )
        self.max_retries = max_retries
        self.use_post_chunks = use_post_chunks
        self.session_token: str | None = None
        self.peer_info: dict[str, Any] = {}

    def _base_path(self, rel_api_path: str) -> str:
        prefix = self.pool.parsed.path.rstrip("/")
        return f"{prefix}{rel_api_path}"

    def request(
        self,
        method: str,
        api_path: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
        use_auth: bool = True,
    ) -> tuple[int, dict[str, str], bytes]:
        req_headers = {
            "User-Agent": "TunnelFileBridge/1.0",
            "ngrok-skip-browser-warning": "true",
            "Accept-Encoding": "gzip",
        }
        if use_auth and self.session_token:
            req_headers["Authorization"] = f"Bearer {self.session_token}"
        if body is not None:
            req_headers["Content-Length"] = str(len(body))
        if headers:
            req_headers.update(headers)

        full_path = self._base_path(api_path)
        last_exc: Exception | None = None

        for attempt in range(self.max_retries):
            try:
                conn = self.pool.get_conn()
                conn.request(method, full_path, body=body, headers=req_headers)
                resp = conn.getresponse()
                raw = resp.read()
                resp_headers = {k.lower(): v for k, v in resp.getheaders()}
                if resp_headers.get("content-encoding", "").lower() == "gzip" and raw:
                    raw = gzip.decompress(raw)

                if resp.status in _RETRYABLE_STATUSES and attempt < self.max_retries - 1:
                    time.sleep(min(0.5 * (2**attempt), 8.0) + random.uniform(0.0, 0.25))
                    continue
                return resp.status, resp_headers, raw
            except (http.client.HTTPException, OSError, TimeoutError) as exc:
                last_exc = exc
                self.pool.reset_conn()
                if attempt < self.max_retries - 1:
                    time.sleep(min(0.5 * (2**attempt), 8.0) + random.uniform(0.0, 0.25))
                    continue
                break

        raise BridgeClientError(f"{method} {api_path} failed after {self.max_retries} attempts: {last_exc}")

    def request_json(
        self,
        method: str,
        api_path: str,
        payload: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        use_auth: bool = True,
    ) -> tuple[int, dict[str, Any]]:
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        req_hdrs = dict(headers or {})
        if body is not None:
            req_hdrs.setdefault("Content-Type", "application/json")
        status, _, raw = self.request(method, api_path, body=body, headers=req_hdrs, use_auth=use_auth)
        data = json.loads(raw.decode("utf-8")) if raw else {}
        return status, data

    def handshake(self, local_config: NodeConfig, include_manifest: bool = True) -> dict[str, Any]:
        """Perform mutual HMAC-SHA256 challenge-response handshake and role verification."""
        st, ch = self.request_json("GET", "/api/v1/challenge", use_auth=False)
        if st != 200:
            raise BridgeClientError(f"Challenge failed ({st}): {ch}")

        client_nonce = secrets.token_hex(16)
        manifest_summary = (
            summarize_manifest(scan_source_manifest(local_config.root_dir, include_hashes=True))
            if include_manifest
            else None
        )
        unsigned: dict[str, Any] = {
            "node_id": local_config.node_id,
            "name": local_config.name,
            "role": local_config.role,
            "tunnel_provider": local_config.tunnel_provider,
            "public_url": local_config.public_url,
            "capabilities": local_config.capabilities,
            "client_nonce": client_nonce,
            "server_nonce": ch["server_nonce"],
            "timestamp": int(time.time()),
            "allow_same_role": local_config.allow_same_role,
            "manifest_summary": manifest_summary,
        }
        signed = {**unsigned, "sig": sign_payload(local_config.secret, unsigned)}
        st, resp = self.request_json("POST", "/api/v1/handshake", payload=signed, use_auth=False)
        if st != 200:
            raise BridgeClientError(f"Handshake rejected ({st}): {resp}")

        peer_sig = str(resp.get("sig") or "")
        resp_unsigned = {k: v for k, v in resp.items() if k != "sig"}
        if not verify_payload_signature(local_config.secret, resp_unsigned, peer_sig):
            raise BridgeClientError("Mutual authentication failed: peer HMAC signature is invalid!")
        if resp.get("client_nonce") != client_nonce:
            raise BridgeClientError("Mutual authentication failed: echoed client_nonce mismatch!")

        self.session_token = str(resp["session_token"])
        self.peer_info = resp
        return resp

    def get_remote_manifest(self) -> dict[str, Any]:
        st, data = self.request_json("GET", "/api/v1/manifest")
        if st != 200:
            raise BridgeClientError(f"Failed to fetch remote manifest ({st}): {data}")
        return data

    def _effective_chunk_size(self, requested_chunk_size: int) -> int:
        if requested_chunk_size <= 0:
            requested_chunk_size = DEFAULT_CHUNK_SIZE
        return min(requested_chunk_size, MAX_CLOUDFLARE_CHUNK_SIZE)

    def push_file(
        self,
        local_path: Path,
        remote_rel_path: str,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        workers: int = DEFAULT_WORKERS,
        progress_cb: ProgressCallback | None = None,
    ) -> dict[str, Any]:
        """Upload a single file using parallel verified chunks with instant resume."""
        t0 = time.monotonic()
        local_path = Path(local_path)
        if not local_path.is_file():
            raise FileNotFoundError(f"Source file not found: {local_path}")

        eff_chunk = self._effective_chunk_size(chunk_size)
        eff_workers = max(1, min(workers, MAX_WORKERS))
        total_size = int(local_path.stat().st_size)
        file_sha = sha256_file(local_path)

        st, init_data = self.request_json(
            "POST",
            "/api/v1/uploads/init",
            payload={
                "rel_path": remote_rel_path,
                "total_size": total_size,
                "file_sha256": file_sha,
                "chunk_size": eff_chunk,
            },
        )
        if st != 200:
            raise BridgeClientError(f"Upload init failed ({st}): {init_data}")

        upload_id = str(init_data["upload_id"])
        total_chunks = int(init_data["total_chunks"])
        existing = set(int(i) for i in init_data.get("existing_chunks", []))
        missing = [i for i in range(total_chunks) if i not in existing]
        chunk_method = "POST" if self.use_post_chunks else "PUT"

        bytes_done = sum(
            (total_size - i * eff_chunk) if i == total_chunks - 1 else eff_chunk for i in existing
        )
        prog_lock = threading.Lock()
        if progress_cb:
            progress_cb(bytes_done, total_size, remote_rel_path)

        def _upload_chunk(idx: int) -> int:
            offset = idx * eff_chunk
            length = min(eff_chunk, total_size - offset)
            with local_path.open("rb") as f:
                f.seek(offset)
                data = f.read(length)
            chunk_sha = hashlib.sha256(data).hexdigest()
            put_st, _, raw = self.request(
                chunk_method,
                f"/api/v1/uploads/{upload_id}/chunks/{idx}",
                body=data,
                headers={
                    "Content-Type": "application/octet-stream",
                    "X-Chunk-SHA256": chunk_sha,
                },
            )
            if put_st != 200:
                raise BridgeClientError(
                    f"Chunk {idx} upload ({chunk_method}) failed ({put_st}): {raw.decode('utf-8', 'replace')}"
                )
            with prog_lock:
                nonlocal bytes_done
                bytes_done += len(data)
                if progress_cb:
                    progress_cb(bytes_done, total_size, remote_rel_path)
            return len(data)

        bytes_sent = 0
        if missing:
            with ThreadPoolExecutor(max_workers=eff_workers) as pool:
                futures = [pool.submit(_upload_chunk, idx) for idx in missing]
                for fut in as_completed(futures):
                    bytes_sent += fut.result()

        st, commit_data = self.request_json("POST", f"/api/v1/uploads/{upload_id}/commit")
        if st not in (200, 202):
            raise BridgeClientError(f"Commit failed ({st}): {commit_data}")

        while commit_data.get("state") == "committing":
            time.sleep(0.35)
            st, commit_data = self.request_json("GET", f"/api/v1/uploads/{upload_id}/status")
            if st != 200:
                raise BridgeClientError(f"Status poll failed ({st}): {commit_data}")

        if commit_data.get("state") != "completed":
            raise BridgeClientError(f"Upload commit failed: {commit_data.get('error')}")

        elapsed = max(time.monotonic() - t0, 1e-6)
        return {
            "rel_path": remote_rel_path,
            "total_size": total_size,
            "bytes_sent": bytes_sent,
            "resumed_chunks": len(existing),
            "total_chunks": total_chunks,
            "sha256": file_sha,
            "elapsed_sec": round(elapsed, 3),
            "mbps": round((total_size / (1024 * 1024)) / elapsed, 2),
            "verified": True,
        }

    def pull_file(
        self,
        remote_rel_path: str,
        local_dest: Path,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        workers: int = DEFAULT_WORKERS,
        progress_cb: ProgressCallback | None = None,
    ) -> dict[str, Any]:
        """Download a single file via parallel HTTP Range requests with resume & SHA-256 check."""
        t0 = time.monotonic()
        local_dest = Path(local_dest)
        local_dest.parent.mkdir(parents=True, exist_ok=True)
        eff_chunk = self._effective_chunk_size(chunk_size)
        eff_workers = max(1, min(workers, MAX_WORKERS))

        encoded_rel = "/".join(urllib.parse.quote(seg, safe="") for seg in remote_rel_path.split("/"))
        api_path = f"/api/v1/files/{encoded_rel}"
        st, hdrs, _ = self.request("HEAD", api_path)
        if st != 200:
            raise BridgeClientError(f"HEAD {remote_rel_path} failed ({st})")

        total_size = int(hdrs.get("content-length", "0"))
        expected_sha = (hdrs.get("x-file-sha256") or hdrs.get("etag", "")).strip('"')
        if len(expected_sha) != 64:
            raise BridgeClientError("Server did not return valid SHA-256 ETag/X-File-SHA256.")

        part_path = local_dest.parent / f".{local_dest.name}.part"
        meta_path = local_dest.parent / f".{local_dest.name}.part.meta.json"

        if total_size == 0:
            part_path.write_bytes(b"")
            if sha256_file(part_path) != expected_sha:
                raise BridgeClientError("Empty file SHA-256 mismatch.")
            atomic_replace(part_path, local_dest)
            meta_path.unlink(missing_ok=True)
            return {
                "rel_path": remote_rel_path,
                "total_size": 0,
                "bytes_downloaded": 0,
                "resumed_chunks": 0,
                "total_chunks": 0,
                "sha256": expected_sha,
                "elapsed_sec": round(time.monotonic() - t0, 3),
                "mbps": 0.0,
                "verified": True,
            }

        total_chunks = math.ceil(total_size / eff_chunk)
        completed: set[int] = set()
        if part_path.is_file() and meta_path.is_file():
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
                if (
                    meta.get("expected_sha256") == expected_sha
                    and int(meta.get("total_size", -1)) == total_size
                    and int(meta.get("chunk_size", -1)) == eff_chunk
                ):
                    completed = set(int(i) for i in meta.get("completed_chunks", []))
            except (OSError, json.JSONDecodeError, ValueError):
                completed = set()

        if not part_path.is_file() or part_path.stat().st_size != total_size:
            completed = set()
            with part_path.open("wb") as f:
                f.truncate(total_size)

        missing = [i for i in range(total_chunks) if i not in completed]
        bytes_done = sum(
            (total_size - i * eff_chunk) if i == total_chunks - 1 else eff_chunk for i in completed
        )
        write_lock = threading.Lock()
        if progress_cb:
            progress_cb(bytes_done, total_size, remote_rel_path)

        def _save_meta() -> None:
            tmp_m = local_dest.parent / f".{local_dest.name}.{secrets.token_hex(4)}.meta.tmp"
            tmp_m.write_text(
                json.dumps(
                    {
                        "expected_sha256": expected_sha,
                        "total_size": total_size,
                        "chunk_size": eff_chunk,
                        "completed_chunks": sorted(completed),
                    }
                ),
                encoding="utf-8",
            )
            atomic_replace(tmp_m, meta_path)

        bytes_downloaded = 0
        with part_path.open("r+b") as out_f:

            def _pull_chunk(idx: int) -> int:
                start = idx * eff_chunk
                end = min(total_size - 1, start + eff_chunk - 1)
                expected_len = end - start + 1
                get_st, _, chunk_data = self.request(
                    "GET",
                    api_path,
                    headers={"Range": f"bytes={start}-{end}", "If-Range": f'"{expected_sha}"'},
                )
                if get_st != 206 or len(chunk_data) != expected_len:
                    raise BridgeClientError(
                        f"Range pull chunk {idx} failed (status={get_st}, len={len(chunk_data)}/{expected_len})"
                    )
                with write_lock:
                    nonlocal bytes_done
                    out_f.seek(start)
                    out_f.write(chunk_data)
                    completed.add(idx)
                    _save_meta()
                    bytes_done += len(chunk_data)
                    if progress_cb:
                        progress_cb(bytes_done, total_size, remote_rel_path)
                return len(chunk_data)

            if missing:
                with ThreadPoolExecutor(max_workers=eff_workers) as pool:
                    futures = [pool.submit(_pull_chunk, idx) for idx in missing]
                    for fut in as_completed(futures):
                        bytes_downloaded += fut.result()

            out_f.flush()
            os.fsync(out_f.fileno())

        actual_sha = sha256_file(part_path)
        if actual_sha != expected_sha:
            raise BridgeClientError(
                f"Downloaded file corrupted (SHA-256 mismatch: {actual_sha} != {expected_sha})"
            )

        atomic_replace(part_path, local_dest)
        meta_path.unlink(missing_ok=True)
        elapsed = max(time.monotonic() - t0, 1e-6)
        return {
            "rel_path": remote_rel_path,
            "total_size": total_size,
            "bytes_downloaded": bytes_downloaded,
            "resumed_chunks": len(completed) - len(missing),
            "total_chunks": total_chunks,
            "sha256": actual_sha,
            "elapsed_sec": round(elapsed, 3),
            "mbps": round((total_size / (1024 * 1024)) / elapsed, 2),
            "verified": True,
        }

    def sync_directory(
        self,
        local_dir: Path,
        direction: str,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        workers: int = DEFAULT_WORKERS,
        dry_run: bool = False,
        progress_cb: ProgressCallback | None = None,
    ) -> dict[str, Any]:
        """Smart hybrid delta sync: tar-batches tiny files and parallel-chunks large files."""
        if direction not in ("push", "pull"):
            raise ValueError("direction must be 'push' or 'pull'.")

        t0 = time.monotonic()
        local_dir = Path(local_dir).resolve()
        local_manifest = scan_source_manifest(local_dir, include_hashes=True)
        remote_manifest = self.get_remote_manifest()

        if direction == "push":
            diff = diff_manifests(local_manifest, remote_manifest)
        else:
            diff = diff_manifests(remote_manifest, local_manifest)

        if dry_run or diff["in_sync"]:
            return {
                "direction": direction,
                "dry_run": dry_run,
                "in_sync": diff["in_sync"],
                "small_files": len(diff["to_transfer_small"]),
                "large_files": len(diff["to_transfer_large"]),
                "skipped_unchanged": len(diff["unchanged"]),
                "transfer_bytes": diff["transfer_bytes"],
                "elapsed_sec": round(time.monotonic() - t0, 3),
                "all_verified": True,
            }

        peer_caps = set(self.peer_info.get("capabilities", []))
        local_caps = set(detect_capabilities())
        compression = "zstd" if ("tar_zstd" in peer_caps and "tar_zstd" in local_caps) else "gzip"

        # Group small files into bounded batches <= TAR_BATCH_MAX_BYTES
        batches: list[list[str]] = []
        current_batch: list[str] = []
        current_bytes = 0
        for item in diff["to_transfer_small"]:
            sz = int(item["size"])
            if current_batch and (current_bytes + sz > TAR_BATCH_MAX_BYTES):
                batches.append(current_batch)
                current_batch = []
                current_bytes = 0
            current_batch.append(item["rel_path"])
            current_bytes += sz
        if current_batch:
            batches.append(current_batch)

        small_transferred = 0
        for batch_paths in batches:
            if direction == "push":
                archive_bytes, batch_sha = TarBatchHelper.pack_files_to_tar_bytes(
                    local_dir, batch_paths, compression=compression
                )
                st, _, raw = self.request(
                    "POST",
                    "/api/v1/sync/tar-push",
                    body=archive_bytes,
                    headers={
                        "Content-Type": "application/octet-stream",
                        "X-Batch-SHA256": batch_sha,
                        "X-Compression": compression,
                    },
                )
                if st != 200:
                    raise BridgeClientError(f"tar-push failed ({st}): {raw.decode('utf-8', 'replace')}")
                small_transferred += len(batch_paths)
            else:
                st, hdrs, archive_bytes = self.request(
                    "POST",
                    "/api/v1/sync/tar-pull",
                    body=json.dumps({"paths": batch_paths, "compression": compression}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                )
                if st != 200:
                    raise BridgeClientError(f"tar-pull failed ({st}): {archive_bytes.decode('utf-8', 'replace')}")
                batch_sha = hdrs.get("x-batch-sha256")
                resp_comp = hdrs.get("x-compression", compression)
                TarBatchHelper.unpack_tar_bytes_verified(
                    local_dir, archive_bytes, batch_sha, compression=resp_comp
                )
                small_transferred += len(batch_paths)

        large_transferred = 0
        for item in diff["to_transfer_large"]:
            rel_p = item["rel_path"]
            _, safe_local = safe_resolve_path(local_dir, rel_p)
            if direction == "push":
                self.push_file(safe_local, rel_p, chunk_size=chunk_size, workers=workers, progress_cb=progress_cb)
            else:
                self.pull_file(rel_p, safe_local, chunk_size=chunk_size, workers=workers, progress_cb=progress_cb)
            large_transferred += 1

        return {
            "direction": direction,
            "dry_run": False,
            "in_sync": False,
            "small_batched_files": small_transferred,
            "tar_batches": len(batches),
            "compression": compression,
            "large_chunked_files": large_transferred,
            "skipped_unchanged": len(diff["unchanged"]),
            "transfer_bytes": diff["transfer_bytes"],
            "elapsed_sec": round(time.monotonic() - t0, 3),
            "all_verified": True,
        }
