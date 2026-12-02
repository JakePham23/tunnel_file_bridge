"""Cloudflare Tunnel (cloudflared) and ngrok subprocess orchestration & URL auto-discovery."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from dataclasses import dataclass, field
from typing import Any

_CF_URL_RE = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com")


def parse_cloudflared_url(line: str) -> str | None:
    """Extract trycloudflare.com quick tunnel URL from a cloudflared log line."""
    m = _CF_URL_RE.search(line)
    return m.group(0) if m else None


def parse_ngrok_tunnels_json(payload: dict[str, Any]) -> str | None:
    """Extract the preferred HTTPS public_url from ngrok's local 4040 /api/tunnels JSON."""
    tunnels = payload.get("tunnels") or []
    https_url: str | None = None
    fallback_url: str | None = None
    for entry in tunnels:
        pub = entry.get("public_url")
        if not isinstance(pub, str) or not pub:
            continue
        if pub.startswith("https://"):
            https_url = pub.rstrip("/")
            break
        if fallback_url is None:
            fallback_url = pub.rstrip("/")
    return https_url or fallback_url


def build_cloudflared_env(base_env: dict[str, str] | None = None) -> dict[str, str]:
    """Ensure 127.0.0.1 and localhost bypass corporate HTTP_PROXY/HTTPS_PROXY for local origin."""
    env = dict(os.environ if base_env is None else base_env)
    has_proxy = any(env.get(k) for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"))
    if has_proxy:
        existing = env.get("NO_PROXY") or env.get("no_proxy") or ""
        parts = [p.strip() for p in existing.split(",") if p.strip()]
        for local_host in ("127.0.0.1", "localhost"):
            if local_host not in parts:
                parts.append(local_host)
        merged = ",".join(parts)
        env["NO_PROXY"] = merged
        env["no_proxy"] = merged
    return env


@dataclass
class TunnelHandle:
    """Managed background tunnel subprocess."""

    provider: str
    public_url: str
    process: subprocess.Popen[str] | None
    details: dict[str, Any] = field(default_factory=dict)

    def stop(self) -> None:
        if self.process is None:
            return
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()


def start_cloudflare_tunnel(
    local_port: int,
    protocol: str = "http2",
    named_token: str | None = None,
    public_url: str | None = None,
    timeout: float = 30.0,
) -> TunnelHandle:
    """Start cloudflared (defaulting to --protocol http2 for corporate firewall traversal)."""
    binary = shutil.which("cloudflared")
    if not binary:
        raise RuntimeError(
            "Không tìm thấy 'cloudflared' trong PATH. "
            "Cài đặt: brew install cloudflared (macOS) hoặc tải từ https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/"
        )

    if named_token:
        if not public_url:
            raise ValueError("Khi dùng --cf-token (Named Tunnel), cần truyền kèm --public-url.")
        cmd = [
            binary,
            "tunnel",
            "--protocol",
            protocol,
            "--no-autoupdate",
            "run",
            "--token",
            named_token,
        ]
    else:
        cmd = [
            binary,
            "tunnel",
            "--protocol",
            protocol,
            "--no-autoupdate",
            "--url",
            f"http://127.0.0.1:{local_port}",
        ]

    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=build_cloudflared_env(),
    )

    found_url: dict[str, str | None] = {"url": public_url.rstrip("/") if public_url else None}
    recent_logs: deque[str] = deque(maxlen=30)
    ready_event = threading.Event()
    if found_url["url"]:
        ready_event.set()

    def _drain_stderr() -> None:
        assert proc.stderr is not None
        for line in proc.stderr:
            stripped = line.rstrip()
            recent_logs.append(stripped)
            if not found_url["url"]:
                url = parse_cloudflared_url(stripped)
                if url:
                    found_url["url"] = url
                    ready_event.set()

    threading.Thread(target=_drain_stderr, daemon=True).start()

    if not ready_event.wait(timeout=timeout):
        proc.terminate()
        tail = "\n".join(recent_logs)
        raise RuntimeError(
            f"cloudflared không trả về URL trong {timeout}s (protocol={protocol}). Log gần nhất:\n{tail}"
        )

    if proc.poll() is not None and not found_url["url"]:
        tail = "\n".join(recent_logs)
        raise RuntimeError(f"cloudflared thoát sớm với mã {proc.returncode}:\n{tail}")

    return TunnelHandle(
        provider="cloudflare",
        public_url=str(found_url["url"]),
        process=proc,
        details={"protocol": protocol, "quick_tunnel": not bool(named_token)},
    )


def start_ngrok_tunnel(
    local_port: int,
    domain: str | None = None,
    api_port: int = 4040,
    timeout: float = 20.0,
) -> TunnelHandle:
    """Start ngrok HTTP tunnel and discover its public_url via http://127.0.0.1:4040/api/tunnels."""
    binary = shutil.which("ngrok")
    if not binary:
        raise RuntimeError(
            "Không tìm thấy 'ngrok' trong PATH. "
            "Cài đặt: brew install ngrok/ngrok/ngrok (macOS) hoặc tải từ https://ngrok.com/download"
        )

    cmd = [binary, "http", str(local_port), "--log=stdout"]
    if domain:
        cmd.append(f"--domain={domain}")

    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    )

    recent_logs: deque[str] = deque(maxlen=30)

    def _drain_stdout() -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            recent_logs.append(line.rstrip())

    threading.Thread(target=_drain_stdout, daemon=True).start()

    deadline = time.monotonic() + timeout
    api_url = f"http://127.0.0.1:{api_port}/api/tunnels"
    discovered: str | None = None

    while time.monotonic() < deadline:
        if proc.poll() is not None:
            tail = "\n".join(recent_logs)
            raise RuntimeError(f"ngrok thoát sớm với mã {proc.returncode}:\n{tail}")
        try:
            with urllib.request.urlopen(api_url, timeout=1.5) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                discovered = parse_ngrok_tunnels_json(data)
                if discovered:
                    break
        except (urllib.error.URLError, OSError, json.JSONDecodeError):
            pass
        time.sleep(0.35)

    if not discovered:
        proc.terminate()
        tail = "\n".join(recent_logs)
        raise RuntimeError(f"Không lấy được ngrok public_url từ {api_url} sau {timeout}s:\n{tail}")

    return TunnelHandle(
        provider="ngrok",
        public_url=discovered,
        process=proc,
        details={"api_url": api_url, "domain": domain},
    )
