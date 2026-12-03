"""HTTP/1.1 ThreadingHTTPServer implementing handshake, chunked push (PUT/POST), Range pull, and delta tar sync."""

from __future__ import annotations

import gzip
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .config import MAX_CLOUDFLARE_CHUNK_SIZE, PROTOCOL_VERSION, RAW_UPLOAD_MAX_BYTES, NodeConfig
from .manifest import scan_source_manifest, sha256_file, summarize_manifest
from .security import (
    ReplayCache,
    SessionTokenManager,
    safe_resolve_path,
    sign_payload,
    verify_payload_signature,
)
from .storage import TarBatchHelper, UploadSessionManager, atomic_replace
from .webui import render_webui_html

_RANGE_RE = re.compile(r"^bytes=(\d*)-(\d*)$")


class BridgeHTTPServer(ThreadingHTTPServer):
    """Multi-threaded HTTP/1.1 server for dual-node file transfers."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], config: NodeConfig) -> None:
        self.config = config
        self.uploads = UploadSessionManager(config.root_dir)
        self.tokens = SessionTokenManager(config.secret)
        self.replay = ReplayCache()
        self.known_peers: dict[str, dict[str, Any]] = {}
        self.peers_lock = threading.Lock()
        super().__init__(server_address, BridgeRequestHandler)

    def node_info_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.config.node_id,
            "name": self.config.name,
            "role": self.config.role,
            "tunnel_provider": self.config.tunnel_provider,
            "public_url": self.config.public_url,
            "protocol_version": PROTOCOL_VERSION,
            "capabilities": self.config.capabilities,
        }


class BridgeRequestHandler(BaseHTTPRequestHandler):
    """HTTP/1.1 request handler with strict Content-Length and CORS/ngrok/proxy support."""

    protocol_version = "HTTP/1.1"
    server: BridgeHTTPServer

    def setup(self) -> None:
        super().setup()
        self.request.settimeout(90.0)

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress noisy per-chunk stderr logging; errors can be logged explicitly if needed.
        return

    def _send_cors_headers(self) -> None:
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header(
            "Access-Control-Allow-Headers",
            "Authorization, Content-Type, X-Chunk-SHA256, X-Batch-SHA256, X-File-SHA256, X-Compression, ngrok-skip-browser-warning",
        )
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, HEAD, OPTIONS")

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str = "application/octet-stream",
        extra_headers: dict[str, str] | None = None,
        head_only: bool = False,
    ) -> None:
        self.send_response(status)
        self._send_cors_headers()
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if not head_only and body:
            self.wfile.write(body)

    def _send_json(
        self,
        status: int,
        payload: dict[str, Any],
        extra_headers: dict[str, str] | None = None,
        allow_gzip: bool = False,
    ) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = dict(extra_headers or {})
        if allow_gzip and "gzip" in (self.headers.get("Accept-Encoding") or "").lower() and len(raw) > 1024:
            raw = gzip.compress(raw, compresslevel=1)
            headers["Content-Encoding"] = "gzip"
        self._send_bytes(status, raw, content_type="application/json; charset=utf-8", extra_headers=headers)

    def _read_body(self, max_bytes: int = MAX_CLOUDFLARE_CHUNK_SIZE + 1024 * 1024) -> bytes:
        te = (self.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in te:
            chunks: list[bytes] = []
            total = 0
            while True:
                line = self.rfile.readline(64)
                if not line:
                    raise ValueError("Unexpected EOF while reading chunked body.")
                size_str = line.split(b";", 1)[0].strip()
                chunk_len = int(size_str, 16)
                if chunk_len == 0:
                    # Consume trailing CRLF / trailers
                    while True:
                        trailer = self.rfile.readline(1024)
                        if trailer in (b"\r\n", b"\n", b""):
                            break
                    break
                total += chunk_len
                if total > max_bytes:
                    raise ValueError("Payload exceeds maximum allowed size.")
                data = self.rfile.read(chunk_len)
                if len(data) != chunk_len:
                    raise ValueError("Incomplete chunked body.")
                chunks.append(data)
                self.rfile.read(2)  # trailing CRLF
            return b"".join(chunks)

        cl_header = self.headers.get("Content-Length")
        if cl_header is None:
            return b""
        length = int(cl_header)
        if length < 0 or length > max_bytes:
            raise ValueError(f"Content-Length {length} exceeds allowed limit {max_bytes}.")
        if length == 0:
            return b""
        data = self.rfile.read(length)
        if len(data) != length:
            raise ValueError("Incomplete request body.")
        return data

    def _read_json_body(self) -> dict[str, Any]:
        raw = self._read_body(max_bytes=8 * 1024 * 1024)
        if not raw:
            return {}
        return json.loads(raw.decode("utf-8"))

    def _require_auth(self, query_params: dict[str, list[str]]) -> dict[str, Any] | None:
        auth = self.headers.get("Authorization") or ""
        token = ""
        if auth.lower().startswith("bearer "):
            token = auth[7:].strip()
        elif "token" in query_params and query_params["token"]:
            token = query_params["token"][0]
        claims = self.server.tokens.verify(token)
        if not claims:
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized_or_expired_token"})
            return None
        return claims

    def _handle_chunk_upload(self, upload_id: str, idx_str: str) -> None:
        try:
            idx = int(idx_str)
            chunk_data = self._read_body(max_bytes=MAX_CLOUDFLARE_CHUNK_SIZE)
            expected_sha = self.headers.get("X-Chunk-SHA256") or ""
            res = self.server.uploads.save_chunk(upload_id, idx, chunk_data, expected_sha)
            self._send_json(HTTPStatus.OK, res)
        except FileNotFoundError:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown_upload_id"})
        except ValueError as exc:
            msg = str(exc)
            code = HTTPStatus.UNPROCESSABLE_ENTITY if "checksum" in msg else HTTPStatus.BAD_REQUEST
            self._send_json(code, {"error": msg})

    def do_OPTIONS(self) -> None:
        self.send_response(HTTPStatus.NO_CONTENT)
        self._send_cors_headers()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_HEAD(self) -> None:
        self._handle_get_or_head(head_only=True)

    def do_GET(self) -> None:
        self._handle_get_or_head(head_only=False)

    def _handle_get_or_head(self, head_only: bool) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if path == "/" and not head_only:
            html_bytes = render_webui_html(self.server.node_info_dict())
            self._send_bytes(HTTPStatus.OK, html_bytes, content_type="text/html; charset=utf-8")
            return

        if path == "/api/v1/health":
            self._send_json(
                HTTPStatus.OK,
                {"status": "ok", "protocol_version": PROTOCOL_VERSION, "role": self.server.config.role},
            )
            return

        if path == "/api/v1/challenge":
            info = self.server.node_info_dict()
            info["server_nonce"] = secrets.token_hex(16)
            info["server_ts"] = int(time.time())
            self._send_json(HTTPStatus.OK, info)
            return

        # Authenticated routes
        if not self._require_auth(query):
            return

        if path == "/api/v1/manifest":
            manifest = scan_source_manifest(self.server.config.root_dir, include_hashes=True)
            self._send_json(HTTPStatus.OK, manifest, allow_gzip=True)
            return

        if path.startswith("/api/v1/uploads/") and path.endswith("/status"):
            parts = path.split("/")
            if len(parts) == 6:
                upload_id = parts[4]
                try:
                    status = self.server.uploads.get_status(upload_id)
                    self._send_json(HTTPStatus.OK, status)
                except FileNotFoundError:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown_upload_id"})
                return

        if path.startswith("/api/v1/files/"):
            raw_rel = urllib.parse.unquote(path[len("/api/v1/files/") :])
            try:
                norm_rel, full_path = safe_resolve_path(self.server.config.root_dir, raw_rel)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            if not full_path.is_file():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "file_not_found"})
                return

            file_size = int(full_path.stat().st_size)
            file_sha = sha256_file(full_path)
            etag = f'"{file_sha}"'

            common_headers = {
                "Accept-Ranges": "bytes",
                "ETag": etag,
                "X-File-SHA256": file_sha,
            }
            if query.get("download", ["0"])[0] == "1":
                common_headers["Content-Disposition"] = f'attachment; filename="{Path(norm_rel).name}"'

            range_hdr = self.headers.get("Range")
            if_range = self.headers.get("If-Range")
            if range_hdr and if_range and if_range.strip() not in (etag, file_sha):
                range_hdr = None

            if range_hdr:
                m = _RANGE_RE.match(range_hdr.strip())
                if not m:
                    self._send_bytes(
                        HTTPStatus.REQUESTED_RANGE_NOT_SATISFIABLE,
                        b"",
                        extra_headers={**common_headers, "Content-Range": f"bytes */{file_size}"},
                        head_only=True,
                    )
                    return
                start_s, end_s = m.groups()
                if file_size == 0:
                    self._send_bytes(
                        HTTPStatus.REQUESTED_RANGE_NOT_SATISFIABLE,
                        b"",
                        extra_headers={**common_headers, "Content-Range": "bytes */0"},
                        head_only=True,
                    )
                    return
                if start_s == "" and end_s == "":
                    self._send_bytes(
                        HTTPStatus.REQUESTED_RANGE_NOT_SATISFIABLE,
                        b"",
                        extra_headers={**common_headers, "Content-Range": f"bytes */{file_size}"},
                        head_only=True,
                    )
                    return
                if start_s == "":
                    suffix_len = int(end_s)
                    start = max(0, file_size - suffix_len)
                    end = file_size - 1
                else:
                    start = int(start_s)
                    end = int(end_s) if end_s else file_size - 1

                if start < 0 or start > end or end >= file_size:
                    self._send_bytes(
                        HTTPStatus.REQUESTED_RANGE_NOT_SATISFIABLE,
                        b"",
                        extra_headers={**common_headers, "Content-Range": f"bytes */{file_size}"},
                        head_only=True,
                    )
                    return

                length = end - start + 1
                self.send_response(HTTPStatus.PARTIAL_CONTENT)
                self._send_cors_headers()
                for k, v in common_headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Range", f"bytes {start}-{end}/{file_size}")
                self.send_header("Content-Length", str(length))
                self.end_headers()
                if not head_only:
                    self._stream_file_slice(full_path, start, length)
                return

            self.send_response(HTTPStatus.OK)
            self._send_cors_headers()
            for k, v in common_headers.items():
                self.send_header(k, v)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(file_size))
            self.end_headers()
            if not head_only and file_size > 0:
                self._stream_file_slice(full_path, 0, file_size)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

    def _stream_file_slice(self, path: Path, offset: int, length: int) -> None:
        remaining = length
        with path.open("rb") as f:
            f.seek(offset)
            while remaining > 0:
                chunk = f.read(min(256 * 1024, remaining))
                if not chunk:
                    break
                self.wfile.write(chunk)
                remaining -= len(chunk)

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if path == "/api/v1/auth/login":
            try:
                body = self._read_json_body()
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"invalid_json: {exc}"})
                return
            supplied = str(body.get("secret") or "")
            if not hmac.compare_digest(supplied, self.server.config.secret):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "invalid_secret"})
                return
            token = self.server.tokens.issue("webui-user", "client")
            self._send_json(HTTPStatus.OK, {"session_token": token, "node": self.server.node_info_dict()})
            return

        if path == "/api/v1/handshake":
            try:
                body = self._read_json_body()
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"invalid_json: {exc}"})
                return

            sig = str(body.get("sig") or "")
            unsigned = {k: v for k, v in body.items() if k != "sig"}
            if not verify_payload_signature(self.server.config.secret, unsigned, sig):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "invalid_hmac_signature"})
                return

            ts = int(unsigned.get("timestamp", 0))
            if abs(int(time.time()) - ts) > 60:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "timestamp_out_of_window"})
                return

            client_nonce = str(unsigned.get("client_nonce") or "")
            if not self.server.replay.check_and_store(client_nonce):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "replayed_or_invalid_nonce"})
                return

            peer_role = str(unsigned.get("role") or "")
            allow_same = bool(unsigned.get("allow_same_role", False)) or self.server.config.allow_same_role
            if peer_role == self.server.config.role and not allow_same:
                self._send_json(
                    HTTPStatus.CONFLICT,
                    {"error": f"role_conflict: both nodes have role '{peer_role}'"},
                )
                return

            peer_id = str(unsigned.get("node_id") or "unknown")
            with self.server.peers_lock:
                self.server.known_peers[peer_id] = {
                    "node_id": peer_id,
                    "name": unsigned.get("name"),
                    "role": peer_role,
                    "tunnel_provider": unsigned.get("tunnel_provider"),
                    "public_url": unsigned.get("public_url"),
                    "capabilities": unsigned.get("capabilities", []),
                    "manifest_summary": unsigned.get("manifest_summary"),
                    "last_seen": int(time.time()),
                }

            local_manifest = scan_source_manifest(self.server.config.root_dir, include_hashes=True)
            session_token = self.server.tokens.issue(peer_id, peer_role)
            resp_unsigned: dict[str, Any] = {
                **self.server.node_info_dict(),
                "client_nonce": client_nonce,
                "server_nonce": unsigned.get("server_nonce"),
                "timestamp": int(time.time()),
                "manifest_summary": summarize_manifest(local_manifest),
                "session_token": session_token,
            }
            resp_payload = {**resp_unsigned, "sig": sign_payload(self.server.config.secret, resp_unsigned)}
            self._send_json(HTTPStatus.OK, resp_payload)
            return

        # Authenticated POST routes
        if not self._require_auth(query):
            return

        # Support POST /api/v1/uploads/{upload_id}/chunks/{idx} for proxies blocking PUT
        if path.startswith("/api/v1/uploads/") and "/chunks/" in path:
            parts = path.split("/")
            if len(parts) == 7 and parts[5] == "chunks":
                self._handle_chunk_upload(parts[4], parts[6])
                return

        if path == "/api/v1/uploads/init":
            try:
                body = self._read_json_body()
                res = self.server.uploads.init_upload(
                    rel_path=str(body["rel_path"]),
                    total_size=int(body["total_size"]),
                    file_sha256=str(body["file_sha256"]),
                    chunk_size=int(body["chunk_size"]),
                )
                self._send_json(HTTPStatus.OK, res)
            except (KeyError, ValueError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if path.startswith("/api/v1/uploads/") and path.endswith("/commit"):
            parts = path.split("/")
            if len(parts) == 6:
                upload_id = parts[4]
                try:
                    status = self.server.uploads.start_commit(upload_id)
                    code = HTTPStatus.ACCEPTED if status["state"] == "committing" else HTTPStatus.OK
                    if status["state"] == "failed":
                        code = HTTPStatus.UNPROCESSABLE_ENTITY
                    self._send_json(code, status)
                except FileNotFoundError:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "unknown_upload_id"})
                except RuntimeError as exc:
                    self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
                return

        if path == "/api/v1/sync/tar-push":
            compression = (self.headers.get("X-Compression") or "gzip").lower()
            expected_sha = self.headers.get("X-Batch-SHA256")
            try:
                raw = self._read_body(max_bytes=MAX_CLOUDFLARE_CHUNK_SIZE)
                res = TarBatchHelper.unpack_tar_bytes_verified(
                    self.server.config.root_dir, raw, expected_sha, compression=compression
                )
                self._send_json(HTTPStatus.OK, res)
            except ValueError as exc:
                code = HTTPStatus.UNPROCESSABLE_ENTITY if "checksum" in str(exc) else HTTPStatus.BAD_REQUEST
                self._send_json(code, {"error": str(exc)})
            return

        if path == "/api/v1/sync/tar-pull":
            try:
                body = self._read_json_body()
                rel_paths = body.get("paths") or []
                compression = str(body.get("compression") or "gzip").lower()
                if not isinstance(rel_paths, list) or not rel_paths:
                    raise ValueError("'paths' must be a non-empty list.")
                archive_bytes, batch_sha = TarBatchHelper.pack_files_to_tar_bytes(
                    self.server.config.root_dir, [str(p) for p in rel_paths], compression=compression
                )
                self._send_bytes(
                    HTTPStatus.OK,
                    archive_bytes,
                    content_type="application/octet-stream",
                    extra_headers={"X-Batch-SHA256": batch_sha, "X-Compression": compression},
                )
            except FileNotFoundError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

    def do_PUT(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if not self._require_auth(query):
            return

        # PUT /api/v1/uploads/{upload_id}/chunks/{idx}
        if path.startswith("/api/v1/uploads/") and "/chunks/" in path:
            parts = path.split("/")
            if len(parts) == 7 and parts[5] == "chunks":
                self._handle_chunk_upload(parts[4], parts[6])
                return

        # PUT /api/v1/raw/{rel_path} (single-shot curl -T helper <= 64 MiB)
        if path.startswith("/api/v1/raw/"):
            raw_rel = urllib.parse.unquote(path[len("/api/v1/raw/") :])
            try:
                norm_rel, dest_path = safe_resolve_path(self.server.config.root_dir, raw_rel)
                data = self._read_body(max_bytes=RAW_UPLOAD_MAX_BYTES)
                actual_sha = hashlib.sha256(data).hexdigest()
                expected_sha = self.headers.get("X-File-SHA256")
                if expected_sha and actual_sha != expected_sha.lower():
                    self._send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": "file_checksum_mismatch"})
                    return
                dest_path.parent.mkdir(parents=True, exist_ok=True)
                part_path = dest_path.parent / f".{dest_path.name}.{secrets.token_hex(4)}.part"
                with part_path.open("wb") as f:
                    f.write(data)
                    f.flush()
                    os.fsync(f.fileno())
                atomic_replace(part_path, dest_path)
                self._send_json(
                    HTTPStatus.OK,
                    {"rel_path": norm_rel, "size": len(data), "sha256": actual_sha, "verified": True},
                )
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
