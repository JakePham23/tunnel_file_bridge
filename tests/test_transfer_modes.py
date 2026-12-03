"""End-to-end tests for handshake, chunked Push, Range Pull, Hybrid Sync, WebUI, and raw PUT."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import threading
from pathlib import Path

import pytest

BRIDGE_ROOT = Path(__file__).resolve().parents[1]
if str(BRIDGE_ROOT) not in sys.path:
    sys.path.insert(0, str(BRIDGE_ROOT))

from bridge.client import BridgeClient, BridgeClientError
from bridge.config import NodeConfig
from bridge.manifest import scan_source_manifest, sha256_file
from bridge.server import BridgeHTTPServer


@pytest.fixture()
def bridge_pair(tmp_path: Path):
    inner_dir = tmp_path / "inner_dir"
    outer_dir = tmp_path / "outer_dir"
    inner_dir.mkdir()
    outer_dir.mkdir()
    secret = "shared-test-secret-123"

    inner_cfg = NodeConfig(
        role="inner",
        root_dir=inner_dir,
        secret=secret,
        host="127.0.0.1",
        port=0,
        tunnel_provider="cloudflare",
    )
    server = BridgeHTTPServer(("127.0.0.1", 0), inner_cfg)
    port = int(server.server_address[1])
    inner_cfg.public_url = f"http://127.0.0.1:{port}"
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()

    outer_cfg = NodeConfig(
        role="outer",
        root_dir=outer_dir,
        secret=secret,
        tunnel_provider="ngrok",
    )
    client = BridgeClient(f"http://127.0.0.1:{port}")
    try:
        yield inner_dir, outer_dir, inner_cfg, outer_cfg, server, client
    finally:
        server.shutdown()
        server.server_close()


def test_mutual_handshake_and_role_guard(bridge_pair) -> None:
    inner_dir, _, _, outer_cfg, _, client = bridge_pair
    peer_resp = client.handshake(outer_cfg)
    assert peer_resp["role"] == "inner"
    assert client.session_token

    # Same-role handshake must be rejected unless allow_same_role=True
    bad_cfg = NodeConfig(role="inner", root_dir=inner_dir, secret=outer_cfg.secret)
    bad_client = BridgeClient(client.peer_url)
    with pytest.raises(BridgeClientError):
        bad_client.handshake(bad_cfg)


def test_mode_a_chunked_push_corruption_resume_and_empty_file(bridge_pair) -> None:
    inner_dir, outer_dir, _, outer_cfg, _, client = bridge_pair
    client.handshake(outer_cfg)

    # 3.5 MiB random-like binary file with 512 KiB chunks
    payload = os.urandom(3 * 1024 * 1024 + 512 * 1024)
    src_file = outer_dir / "big_artifact.bin"
    src_file.write_bytes(payload)
    file_sha = sha256_file(src_file)
    chunk_size = 512 * 1024

    # 1. Pre-upload chunks 0 and 1, plus test corrupted chunk rejection (422)
    st, init_res = client.request_json(
        "POST",
        "/api/v1/uploads/init",
        payload={
            "rel_path": "nested/big_artifact.bin",
            "total_size": len(payload),
            "file_sha256": file_sha,
            "chunk_size": chunk_size,
        },
    )
    assert st == 200
    uid = init_res["upload_id"]

    # Send corrupted checksum -> expect 422
    bad_st, _, _ = client.request(
        "PUT",
        f"/api/v1/uploads/{uid}/chunks/0",
        body=payload[:chunk_size],
        headers={"X-Chunk-SHA256": "0" * 64},
    )
    assert bad_st == 422

    # Upload chunks 0 and 1 validly
    for idx in (0, 1):
        part = payload[idx * chunk_size : (idx + 1) * chunk_size]
        ok_st, _, _ = client.request(
            "PUT",
            f"/api/v1/uploads/{uid}/chunks/{idx}",
            body=part,
            headers={"X-Chunk-SHA256": hashlib.sha256(part).hexdigest()},
        )
        assert ok_st == 200

    # 2. Resume with client.push_file -> should skip 2 already-uploaded chunks
    res = client.push_file(src_file, "nested/big_artifact.bin", chunk_size=chunk_size, workers=4)
    assert res["verified"] is True
    assert res["resumed_chunks"] == 2
    assert res["sha256"] == file_sha
    assert sha256_file(inner_dir / "nested" / "big_artifact.bin") == file_sha

    # 3. Zero-byte empty file
    empty_src = outer_dir / "empty.txt"
    empty_src.write_bytes(b"")
    empty_res = client.push_file(empty_src, "empty.txt", chunk_size=chunk_size, workers=2)
    assert empty_res["verified"] is True
    assert (inner_dir / "empty.txt").read_bytes() == b""


def test_mode_a_post_chunk_fallback_and_resume(bridge_pair) -> None:
    inner_dir, outer_dir, _, outer_cfg, _, client = bridge_pair
    client.use_post_chunks = True
    client.handshake(outer_cfg)

    payload = os.urandom(2 * 1024 * 1024 + 512 * 1024)
    src_file = outer_dir / "post_artifact.bin"
    src_file.write_bytes(payload)
    file_sha = sha256_file(src_file)
    chunk_size = 512 * 1024

    st, init_res = client.request_json(
        "POST",
        "/api/v1/uploads/init",
        payload={
            "rel_path": "nested/post_artifact.bin",
            "total_size": len(payload),
            "file_sha256": file_sha,
            "chunk_size": chunk_size,
        },
    )
    assert st == 200
    uid = init_res["upload_id"]

    bad_st, _, _ = client.request(
        "POST",
        f"/api/v1/uploads/{uid}/chunks/0",
        body=payload[:chunk_size],
        headers={"X-Chunk-SHA256": "0" * 64},
    )
    assert bad_st == 422

    part = payload[:chunk_size]
    ok_st, _, _ = client.request(
        "POST",
        f"/api/v1/uploads/{uid}/chunks/0",
        body=part,
        headers={"X-Chunk-SHA256": hashlib.sha256(part).hexdigest()},
    )
    assert ok_st == 200

    res = client.push_file(src_file, "nested/post_artifact.bin", chunk_size=chunk_size, workers=4)
    assert res["verified"] is True
    assert res["resumed_chunks"] == 1
    assert res["sha256"] == file_sha
    assert sha256_file(inner_dir / "nested" / "post_artifact.bin") == file_sha


def test_mode_b_range_pull_resume_and_416(bridge_pair) -> None:
    inner_dir, outer_dir, _, outer_cfg, _, client = bridge_pair
    client.handshake(outer_cfg)

    payload = os.urandom(2 * 1024 * 1024 + 12345)
    remote_file = inner_dir / "dataset.bin"
    remote_file.write_bytes(payload)
    file_sha = sha256_file(remote_file)
    chunk_size = 512 * 1024

    # Test invalid Range -> 416
    bad_st, _, _ = client.request("GET", "/api/v1/files/dataset.bin", headers={"Range": "bytes=99999999-100000000"})
    assert bad_st == 416

    # Pre-seed .part + .part.meta.json with chunk 0 to verify resume
    dst = outer_dir / "pulled_dataset.bin"
    part = outer_dir / ".pulled_dataset.bin.part"
    meta = outer_dir / ".pulled_dataset.bin.part.meta.json"
    with part.open("wb") as f:
        f.truncate(len(payload))
        f.seek(0)
        f.write(payload[:chunk_size])
    meta.write_text(
        json.dumps(
            {
                "expected_sha256": file_sha,
                "total_size": len(payload),
                "chunk_size": chunk_size,
                "completed_chunks": [0],
            }
        ),
        encoding="utf-8",
    )

    res = client.pull_file("dataset.bin", dst, chunk_size=chunk_size, workers=4)
    assert res["verified"] is True
    assert res["resumed_chunks"] == 1
    assert res["sha256"] == file_sha
    assert sha256_file(dst) == file_sha
    assert not part.exists() and not meta.exists()


def test_mode_c_hybrid_delta_sync_push_and_pull(bridge_pair) -> None:
    inner_dir, outer_dir, _, outer_cfg, _, client = bridge_pair
    client.handshake(outer_cfg)

    # Populate outer_dir with 12 tiny files + 2 large files (>512 KiB) + 1 unchanged file
    for i in range(12):
        sub = outer_dir / "src" / f"mod_{i // 4}"
        sub.mkdir(parents=True, exist_ok=True)
        (sub / f"f_{i}.py").write_text(f"# module {i}\nVALUE = {i}\n", encoding="utf-8")

    (outer_dir / "big_a.bin").write_bytes(os.urandom(700 * 1024))
    (outer_dir / "big_b.bin").write_bytes(os.urandom(800 * 1024))
    (outer_dir / "unchanged.txt").write_text("already-there", encoding="utf-8")
    (inner_dir / "unchanged.txt").write_text("already-there", encoding="utf-8")

    push_res = client.sync_directory(outer_dir, direction="push", chunk_size=512 * 1024, workers=4)
    assert push_res["all_verified"] is True
    assert push_res["small_batched_files"] == 12
    assert push_res["large_chunked_files"] == 2
    assert push_res["skipped_unchanged"] == 1

    m_outer = scan_source_manifest(outer_dir)
    m_inner = scan_source_manifest(inner_dir)
    assert m_outer["manifest_hash"] == m_inner["manifest_hash"]

    # Now add a file on inner_dir and pull-sync back to outer_dir
    (inner_dir / "from_inner.txt").write_text("hello from corporate box", encoding="utf-8")
    pull_res = client.sync_directory(outer_dir, direction="pull", chunk_size=512 * 1024, workers=4)
    assert pull_res["all_verified"] is True
    assert pull_res["small_batched_files"] == 1
    assert (outer_dir / "from_inner.txt").read_text(encoding="utf-8") == "hello from corporate box"


def test_mode_d_webui_and_raw_curl_put(bridge_pair) -> None:
    inner_dir, _, _, outer_cfg, _, client = bridge_pair

    st, hdrs, html_bytes = client.request("GET", "/", use_auth=False)
    assert st == 200
    assert b"Tunnel File Bridge" in html_bytes
    assert "text/html" in hdrs.get("content-type", "")

    login_st, login_data = client.request_json(
        "POST", "/api/v1/auth/login", payload={"secret": outer_cfg.secret}, use_auth=False
    )
    assert login_st == 200
    client.session_token = login_data["session_token"]

    raw_bytes = b"quick curl upload test"
    raw_sha = hashlib.sha256(raw_bytes).hexdigest()
    put_st, _, put_body = client.request(
        "PUT",
        "/api/v1/raw/curl_test.txt",
        body=raw_bytes,
        headers={"X-File-SHA256": raw_sha},
    )
    assert put_st == 200
    assert json.loads(put_body.decode("utf-8"))["verified"] is True
    assert (inner_dir / "curl_test.txt").read_bytes() == raw_bytes
