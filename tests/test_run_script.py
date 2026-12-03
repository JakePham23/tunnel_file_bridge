"""Unit and end-to-end tests for the single-script run.py workflow and Share URL helpers."""

from __future__ import annotations

import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

BRIDGE_ROOT = Path(__file__).resolve().parents[1]
if str(BRIDGE_ROOT) not in sys.path:
    sys.path.insert(0, str(BRIDGE_ROOT))

import run as run_script  # noqa: E402
from bridge.client import BridgeClient  # noqa: E402
from bridge.config import NodeConfig  # noqa: E402
from bridge.manifest import sha256_file  # noqa: E402
from bridge.security import build_share_url, encode_invite_token, parse_share_input  # noqa: E402
from bridge.server import BridgeHTTPServer  # noqa: E402
from bridge.webui import render_webui_html  # noqa: E402


class TestShareUrlAndHelpers(unittest.TestCase):
    def test_build_and_parse_share_url_fragment(self) -> None:
        secret = "s3cr3t+with/chars=123"
        share_url = build_share_url("https://quiet-river.trycloudflare.com/", secret)
        self.assertTrue(share_url.startswith("https://quiet-river.trycloudflare.com/#key="))

        url, parsed_secret = parse_share_input(share_url)
        self.assertEqual(url, "https://quiet-river.trycloudflare.com")
        self.assertEqual(parsed_secret, secret)

    def test_parse_share_input_variants(self) -> None:
        # #k= and #secret=
        self.assertEqual(
            parse_share_input("https://a.trycloudflare.com/#k=abc123"),
            ("https://a.trycloudflare.com", "abc123"),
        )
        self.assertEqual(
            parse_share_input("https://a.trycloudflare.com/#secret=xyz789"),
            ("https://a.trycloudflare.com", "xyz789"),
        )
        # Query param ?key=
        self.assertEqual(
            parse_share_input("https://a.ngrok-free.app/?key=qkey"),
            ("https://a.ngrok-free.app", "qkey"),
        )
        # Missing scheme + surrounding quotes
        self.assertEqual(
            parse_share_input('  "a.trycloudflare.com/#key=quoted"  '),
            ("https://a.trycloudflare.com", "quoted"),
        )
        # Plain URL without key
        self.assertEqual(
            parse_share_input("http://127.0.0.1:8765/"),
            ("http://127.0.0.1:8765", None),
        )
        # bridge1: invite token
        tok = encode_invite_token(
            url="https://demo.trycloudflare.com",
            role="inner",
            node_id="inner-1",
            name="inner@host",
            tunnel_provider="cloudflare",
            secret="toksec",
            include_secret=True,
        )
        self.assertEqual(parse_share_input(tok), ("https://demo.trycloudflare.com", "toksec"))

        # Invalid inputs
        with self.assertRaises(ValueError):
            parse_share_input("   ")
        with self.assertRaises(ValueError):
            parse_share_input("not-a-valid-url")

    def test_clean_path_input_and_choose_tunnel(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "my folder"
            p.mkdir()
            self.assertEqual(run_script.clean_path_input(f'  "{p}"  '), str(p))
            if os.name != "nt":
                escaped = str(p).replace(" ", "\\ ")
                self.assertEqual(run_script.clean_path_input(escaped), str(p))

        self.assertEqual(run_script.choose_tunnel_provider("ngrok", True, True, False), "ngrok")
        self.assertEqual(run_script.choose_tunnel_provider("auto", True, True, False), "cloudflare")
        self.assertEqual(run_script.choose_tunnel_provider("auto", False, True, False), "ngrok")
        self.assertEqual(run_script.choose_tunnel_provider("auto", False, False, False), "none")
        with mock.patch("builtins.input", return_value="2"):
            self.assertEqual(run_script.choose_tunnel_provider("auto", True, True, True), "ngrok")

    def test_webui_contains_fragment_auto_login_and_scrub(self) -> None:
        html_text = render_webui_html(
            {
                "node_id": "inner-test",
                "name": "inner@test",
                "role": "inner",
                "tunnel_provider": "cloudflare",
                "public_url": "https://demo.trycloudflare.com",
                "capabilities": ["chunk_push"],
            }
        ).decode("utf-8")
        self.assertIn("window.location.hash", html_text)
        self.assertIn("history.replaceState", html_text)
        self.assertIn('e.key === "Enter"', html_text)
        self.assertIn('method: "POST"', html_text)

    def test_run_parser_proxy_flags(self) -> None:
        parser = run_script.build_parser()
        parsed = parser.parse_args(
            [
                "https://demo.trycloudflare.com/#key=abc",
                "--use-post-chunks",
                "--ca-bundle",
                "/tmp/corp-ca.pem",
                "--insecure",
            ]
        )
        self.assertTrue(parsed.use_post_chunks)
        self.assertEqual(parsed.ca_bundle, "/tmp/corp-ca.pem")
        self.assertTrue(parsed.insecure)


class TestRunLoopbackE2E(unittest.TestCase):
    def test_share_url_auto_role_handshake_push_pull_sync(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            host_dir = tmp_path / "host_dir"
            client_dir = tmp_path / "client_dir"
            host_dir.mkdir()
            client_dir.mkdir()

            sample = host_dir / "hello.bin"
            sample.write_bytes(os.urandom(128 * 1024))
            secret = "loopback-secret-42"

            host_cfg = NodeConfig(role="inner", root_dir=host_dir, secret=secret, host="127.0.0.1", port=0)
            server = run_script.start_server_with_fallback("127.0.0.1", 0, host_cfg)
            port = int(server.server_address[1])
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()

            try:
                share_url = build_share_url(f"http://127.0.0.1:{port}", secret)
                peer_url, parsed_secret = parse_share_input(share_url)
                self.assertEqual(parsed_secret, secret)

                client = BridgeClient(peer_url)
                detected_role = run_script.detect_opposite_role(client)
                self.assertEqual(detected_role, "outer")

                local_cfg = NodeConfig(role=detected_role, root_dir=client_dir, secret=parsed_secret or "")
                peer_resp = client.handshake(local_cfg, include_manifest=False)
                self.assertEqual(peer_resp["role"], "inner")

                # Pull file
                pulled = client_dir / "pulled.bin"
                client.pull_file("hello.bin", pulled, chunk_size=32 * 1024, workers=2)
                self.assertEqual(sha256_file(pulled), sha256_file(sample))

                # Push file using POST chunks
                client.use_post_chunks = True
                upload_src = client_dir / "upload.txt"
                upload_src.write_text("from-client-via-share-url", encoding="utf-8")
                client.push_file(upload_src, "nested/upload.txt", chunk_size=32 * 1024, workers=2)
                self.assertEqual((host_dir / "nested" / "upload.txt").read_text(encoding="utf-8"), "from-client-via-share-url")
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
