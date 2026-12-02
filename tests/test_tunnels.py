"""Tests for cloudflared/ngrok URL parsers, corporate proxy env builder, and doctor CLI."""

from __future__ import annotations

import sys
from pathlib import Path

BRIDGE_ROOT = Path(__file__).resolve().parents[1]
if str(BRIDGE_ROOT) not in sys.path:
    sys.path.insert(0, str(BRIDGE_ROOT))

from bridge.cli import main as cli_main
from bridge.tunnels import build_cloudflared_env, parse_cloudflared_url, parse_ngrok_tunnels_json


def test_parse_cloudflared_url() -> None:
    line = "2026-12-02T05:00:00Z INF |  https://quiet-river-4291.trycloudflare.com  |"
    assert parse_cloudflared_url(line) == "https://quiet-river-4291.trycloudflare.com"
    assert parse_cloudflared_url("no url here") is None


def test_build_cloudflared_env_adds_no_proxy() -> None:
    env = build_cloudflared_env({"HTTPS_PROXY": "http://corp-proxy:8080", "NO_PROXY": "corp.local"})
    assert "127.0.0.1" in env["NO_PROXY"]
    assert "localhost" in env["NO_PROXY"]
    assert "corp.local" in env["NO_PROXY"]


def test_parse_ngrok_tunnels_json() -> None:
    payload = {
        "tunnels": [
            {"proto": "http", "public_url": "http://abc.ngrok-free.app"},
            {"proto": "https", "public_url": "https://abc.ngrok-free.app"},
        ]
    }
    assert parse_ngrok_tunnels_json(payload) == "https://abc.ngrok-free.app"


def test_doctor_cli_exits_zero() -> None:
    assert cli_main(["doctor"]) == 0
