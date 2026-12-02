"""Cryptographic authentication, replay defense, invite tokens, and path traversal guards."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import posixpath
import re
import secrets
import tarfile
import threading
import time
import urllib.parse
from pathlib import Path, PurePosixPath
from typing import Any

from .config import STATE_DIR_NAME, TMP_DIR_NAME

_DRIVE_RE = re.compile(r"^[A-Za-z]:")


def canonical_json_bytes(obj: dict[str, Any]) -> bytes:
    """Serialize a dict deterministically for HMAC signing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def sign_payload(secret: str, payload: dict[str, Any]) -> str:
    """Compute hex HMAC-SHA256 over canonical JSON payload."""
    return hmac.new(secret.encode("utf-8"), canonical_json_bytes(payload), hashlib.sha256).hexdigest()


def verify_payload_signature(secret: str, payload: dict[str, Any], signature: str) -> bool:
    """Verify hex HMAC-SHA256 signature in constant time."""
    if not signature or not isinstance(signature, str):
        return False
    expected = sign_payload(secret, payload)
    return hmac.compare_digest(expected, signature)


def secret_fingerprint(secret: str) -> str:
    """Return a non-reversible 8-char fingerprint so peers can confirm shared-secret match."""
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()[:8]


class ReplayCache:
    """Thread-safe bounded nonce replay cache with TTL."""

    def __init__(self, ttl_seconds: float = 120.0, max_entries: int = 10000) -> None:
        self._ttl = ttl_seconds
        self._max = max_entries
        self._lock = threading.Lock()
        self._seen: dict[str, float] = {}

    def check_and_store(self, nonce: str) -> bool:
        """Return True if nonce is fresh and record it; False if already seen or invalid."""
        if not nonce or len(nonce) < 8:
            return False
        now = time.time()
        with self._lock:
            expired = [k for k, exp in self._seen.items() if exp <= now]
            for k in expired:
                del self._seen[k]
            if nonce in self._seen:
                return False
            if len(self._seen) >= self._max:
                oldest = min(self._seen.items(), key=lambda item: item[1])[0]
                del self._seen[oldest]
            self._seen[nonce] = now + self._ttl
            return True


class SessionTokenManager:
    """Issue and validate stateless HMAC-SHA256 Bearer session tokens."""

    def __init__(self, secret: str, ttl_seconds: int = 86400) -> None:
        self._secret = secret.encode("utf-8")
        self._ttl = ttl_seconds

    def issue(self, sub: str, role: str) -> str:
        now = int(time.time())
        claims = {"sub": sub, "role": role, "iat": now, "exp": now + self._ttl, "jti": secrets.token_hex(6)}
        body = base64.urlsafe_b64encode(canonical_json_bytes(claims)).decode("ascii").rstrip("=")
        sig = hmac.new(self._secret, body.encode("ascii"), hashlib.sha256).digest()
        sig_b64 = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
        return f"{body}.{sig_b64}"

    def verify(self, token: str) -> dict[str, Any] | None:
        if not token or "." not in token:
            return None
        try:
            body_b64, sig_b64 = token.split(".", 1)
            expected_sig = hmac.new(self._secret, body_b64.encode("ascii"), hashlib.sha256).digest()
            expected_b64 = base64.urlsafe_b64encode(expected_sig).decode("ascii").rstrip("=")
            if not hmac.compare_digest(expected_b64, sig_b64):
                return None
            padded = body_b64 + "=" * (-len(body_b64) % 4)
            claims = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
            if int(claims.get("exp", 0)) < int(time.time()):
                return None
            return claims
        except Exception:
            return None


def encode_invite_token(
    url: str,
    role: str,
    node_id: str,
    name: str,
    tunnel_provider: str,
    secret: str,
    include_secret: bool = False,
) -> str:
    """Create a compact copy-paste invite token (`bridge1:<base64url>`)."""
    payload: dict[str, Any] = {
        "v": 1,
        "url": url.rstrip("/"),
        "role": role,
        "node_id": node_id,
        "name": name,
        "tunnel": tunnel_provider,
        "secret_hint": secret_fingerprint(secret),
    }
    if include_secret:
        payload["secret"] = secret
    raw = canonical_json_bytes(payload)
    encoded = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    return f"bridge1:{encoded}"


def decode_invite_token(token: str) -> dict[str, Any]:
    """Decode a `bridge1:<base64url>` invite token."""
    cleaned = token.strip()
    if not cleaned.startswith("bridge1:"):
        raise ValueError("Invalid invite token prefix; expected 'bridge1:'.")
    b64 = cleaned[len("bridge1:") :]
    padded = b64 + "=" * (-len(b64) % 4)
    try:
        data = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
    except Exception as exc:
        raise ValueError(f"Corrupted invite token: {exc}") from exc
    if not isinstance(data, dict) or not data.get("url"):
        raise ValueError("Invite token missing required 'url' field.")
    return data


def build_share_url(public_url: str, secret: str) -> str:
    """Build a single copy-paste Share URL with the secret in the URL fragment (`#key=...`)."""
    base = public_url.strip().rstrip("/")
    encoded_secret = urllib.parse.quote(secret, safe="")
    return f"{base}/#key={encoded_secret}"


def parse_share_input(raw: str) -> tuple[str, str | None]:
    """Parse a Share URL (`https://.../#key=...`), plain URL, or `bridge1:...` invite token.

    Returns `(base_url, secret_or_none)` with any fragment or secret query params stripped from `base_url`.
    """
    cleaned = raw.strip()
    if len(cleaned) >= 2 and cleaned[0] == cleaned[-1] and cleaned[0] in ("'", '"'):
        cleaned = cleaned[1:-1].strip()
    if not cleaned:
        raise ValueError("URL hoặc mã kết nối không được để trống.")

    if cleaned.startswith("bridge1:"):
        data = decode_invite_token(cleaned)
        secret_val = data.get("secret")
        return str(data["url"]).rstrip("/"), (str(secret_val) if secret_val else None)

    parsed = urllib.parse.urlparse(cleaned)
    if not parsed.scheme:
        parsed = urllib.parse.urlparse(f"https://{cleaned}")
    host = parsed.hostname or ""
    if parsed.scheme not in ("http", "https") or not parsed.netloc or ("." not in host and host not in ("localhost", "::1")):
        raise ValueError(f"URL không hợp lệ: {raw}")

    secret: str | None = None
    frag_params = urllib.parse.parse_qs(parsed.fragment, keep_blank_values=False)
    for key_name in ("key", "k", "secret"):
        vals = frag_params.get(key_name)
        if vals and vals[0]:
            secret = vals[0]
            break

    query_pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    if secret is None and query_pairs:
        q_dict = dict(query_pairs)
        for key_name in ("key", "k", "secret"):
            if q_dict.get(key_name):
                secret = q_dict[key_name]
                break

    filtered_query = [(k, v) for k, v in query_pairs if k not in ("key", "k", "secret")]
    clean_query = urllib.parse.urlencode(filtered_query)
    clean_path = parsed.path.rstrip("/")
    base_url = urllib.parse.urlunparse((parsed.scheme, parsed.netloc, clean_path, "", clean_query, "")).rstrip("/")
    return base_url, secret


def safe_resolve_path(root_dir: Path, rel_path: str) -> tuple[str, Path]:
    """Validate and resolve a relative path strictly inside root_dir.

    Blocks null bytes, backslashes, Windows drive letters, UNC paths, '..' traversal,
    reserved internal state directories, and symlink escapes.
    """
    if not isinstance(rel_path, str) or not rel_path.strip():
        raise ValueError("Empty path is not allowed.")
    if "\x00" in rel_path:
        raise ValueError("Null byte in path.")
    if "\\" in rel_path:
        raise ValueError("Backslashes are not allowed in relative paths; use POSIX '/'.")
    if rel_path.startswith("/") or _DRIVE_RE.match(rel_path):
        raise ValueError("Absolute paths or drive prefixes are not allowed.")

    normalized = posixpath.normpath(rel_path)
    if normalized in (".", "..") or normalized.startswith("../") or normalized.startswith("/"):
        raise ValueError(f"Path traversal rejected: {rel_path}")

    parts = PurePosixPath(normalized).parts
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"Invalid path segments in: {rel_path}")
    if parts[0] in (STATE_DIR_NAME, TMP_DIR_NAME):
        raise ValueError(f"Access to internal directory '{parts[0]}' is forbidden.")

    root_real = root_dir.resolve()
    candidate = root_real.joinpath(*parts)

    # Check every existing ancestor / target for symlink escapes
    cur = root_real
    for part in parts:
        cur = cur / part
        if cur.exists() and cur.is_symlink():
            raise ValueError(f"Symlinks are not permitted in transfer paths: {normalized}")

    resolved = candidate.resolve()
    if not resolved.is_relative_to(root_real):
        raise ValueError(f"Resolved path escapes root_dir: {normalized}")

    return normalized, resolved


def validate_tar_member(member: tarfile.TarInfo, dest_dir: Path) -> str:
    """Validate a TarInfo entry against Tar-Slip (CVE-2007-4559) and symlink attacks."""
    if not (member.isreg() or member.isdir()):
        raise ValueError(f"Unsupported/unsafe tar member type for '{member.name}'.")
    name = member.name.lstrip("./") if member.name.startswith("./") else member.name
    if not name or name == ".":
        if member.isdir():
            return "."
        raise ValueError("Empty tar member name.")
    normalized, target_path = safe_resolve_path(dest_dir, name)
    common = os.path.commonpath([str(dest_dir.resolve()), str(target_path)])
    if common != str(dest_dir.resolve()):
        raise ValueError(f"Tar member escapes destination: {member.name}")
    return normalized
