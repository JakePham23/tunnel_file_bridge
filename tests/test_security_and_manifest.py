"""Tests for HMAC security, replay protection, path/tar-slip defense, and source manifest."""

from __future__ import annotations

import io
import sys
import tarfile
import urllib.parse
from pathlib import Path

import pytest

BRIDGE_ROOT = Path(__file__).resolve().parents[1]
if str(BRIDGE_ROOT) not in sys.path:
    sys.path.insert(0, str(BRIDGE_ROOT))

from bridge.client import build_proxy_tunnel_headers
from bridge.manifest import diff_manifests, scan_source_manifest
from bridge.security import (
    ReplayCache,
    SessionTokenManager,
    decode_invite_token,
    encode_invite_token,
    safe_resolve_path,
    sign_payload,
    verify_payload_signature,
)
from bridge.storage import TarBatchHelper


def test_hmac_and_replay_and_invite_token() -> None:
    secret = "super-secret-key"
    payload = {"node_id": "inner-1", "role": "inner", "ts": 123456}
    sig = sign_payload(secret, payload)
    assert verify_payload_signature(secret, payload, sig)
    assert not verify_payload_signature(secret, {**payload, "role": "outer"}, sig)

    cache = ReplayCache(ttl_seconds=60.0)
    assert cache.check_and_store("nonce-12345678")
    assert not cache.check_and_store("nonce-12345678")

    tm = SessionTokenManager(secret)
    tok = tm.issue("inner-1", "inner")
    claims = tm.verify(tok)
    assert claims is not None and claims["sub"] == "inner-1"
    assert tm.verify(tok + "tamper") is None

    inv = encode_invite_token(
        url="https://demo.trycloudflare.com",
        role="inner",
        node_id="inner-1",
        name="corp-box",
        tunnel_provider="cloudflare",
        secret=secret,
    )
    decoded = decode_invite_token(inv)
    assert decoded["url"] == "https://demo.trycloudflare.com"
    assert "secret" not in decoded
    assert len(decoded["secret_hint"]) == 8


def test_proxy_authorization_header_builder() -> None:
    parsed = urllib.parse.urlparse("http://alice:p%40ssword@corp-proxy:8080")
    hdrs = build_proxy_tunnel_headers(parsed)
    assert hdrs["Proxy-Authorization"].startswith("Basic ")
    no_auth = urllib.parse.urlparse("http://corp-proxy:8080")
    assert build_proxy_tunnel_headers(no_auth) == {}


def test_path_traversal_and_tar_slip_blocked(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")

    for bad in ("../outside.txt", "/etc/passwd", "C:\\win\\sys", "a\x00b", ".bridge_state/node.json", "a\\b"):
        with pytest.raises(ValueError):
            safe_resolve_path(root, bad)

    link = root / "escape_link"
    link.symlink_to(outside)
    with pytest.raises(ValueError):
        safe_resolve_path(root, "escape_link")

    # Build a malicious tar archive containing ../evil.txt
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        data = b"pwned"
        info = tarfile.TarInfo(name="../evil.txt")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))

    with pytest.raises(ValueError):
        TarBatchHelper.unpack_tar_bytes_verified(root, buf.getvalue(), None, compression="gzip")
    assert not (tmp_path / "evil.txt").exists()


def test_source_manifest_profile_cache_and_diff(tmp_path: Path) -> None:
    src = tmp_path / "src"
    dst = tmp_path / "dst"
    src.mkdir()
    dst.mkdir()

    for i in range(6):
        (src / f"file_{i}.py").write_text(f"print({i})\n", encoding="utf-8")
    (src / "unchanged.txt").write_text("same-content", encoding="utf-8")
    (dst / "unchanged.txt").write_text("same-content", encoding="utf-8")

    m1 = scan_source_manifest(src, include_hashes=True)
    assert m1["file_count"] == 7
    assert m1["source_profile"] == "many_small_files"
    assert m1["recommended_mode"] == "tar_batch"
    assert (src / ".bridge_state" / "hash_cache.json").is_file()

    # Second scan uses cache and produces identical manifest_hash
    m2 = scan_source_manifest(src, include_hashes=True)
    assert m1["manifest_hash"] == m2["manifest_hash"]

    m_dst = scan_source_manifest(dst, include_hashes=True)
    diff = diff_manifests(m1, m_dst)
    assert len(diff["unchanged"]) == 1
    assert len(diff["to_transfer_small"]) == 6
    assert len(diff["to_transfer_large"]) == 0
