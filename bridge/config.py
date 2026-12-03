"""Configuration, constants, node identity persistence, and capability probing."""

from __future__ import annotations

import json
import os
import platform
import secrets
import socket
import sys
from dataclasses import dataclass, field
from pathlib import Path

PROTOCOL_VERSION = "1.0"

# Chunking and batching limits tuned for Cloudflare Tunnel (100 MB body cap, 100s timeout)
DEFAULT_CHUNK_SIZE = 8 * 1024 * 1024  # 8 MiB
MAX_CLOUDFLARE_CHUNK_SIZE = 32 * 1024 * 1024  # 32 MiB
TINY_FILE_THRESHOLD = 512 * 1024  # 512 KiB
TAR_BATCH_MAX_BYTES = 24 * 1024 * 1024  # 24 MiB uncompressed target per tar batch
RAW_UPLOAD_MAX_BYTES = 64 * 1024 * 1024  # 64 MiB single-shot raw PUT safety cap

DEFAULT_WORKERS = 4
MAX_WORKERS = 16

STATE_DIR_NAME = ".bridge_state"
TMP_DIR_NAME = ".bridge_tmp"

INCOMPRESSIBLE_EXTENSIONS = frozenset(
    {
        ".zip",
        ".gz",
        ".bz2",
        ".xz",
        ".zst",
        ".7z",
        ".rar",
        ".tar.gz",
        ".tgz",
        ".tbz2",
        ".txz",
        ".mp4",
        ".mkv",
        ".mov",
        ".webm",
        ".avi",
        ".mp3",
        ".aac",
        ".flac",
        ".ogg",
        ".m4a",
        ".jpg",
        ".jpeg",
        ".png",
        ".webp",
        ".avif",
        ".gif",
        ".pdf",
        ".woff2",
        ".whl",
        ".jar",
        ".dmg",
        ".iso",
    }
)

DEFAULT_IGNORES = frozenset(
    {
        ".git",
        "__pycache__",
        ".DS_Store",
        STATE_DIR_NAME,
        TMP_DIR_NAME,
        "node_modules",
        ".venv",
        "venv",
        "*.part",
        "*.part.meta.json",
    }
)


def has_zstandard() -> bool:
    """Return True if fast zstd compression is available in this Python runtime."""
    if sys.version_info >= (3, 14):
        try:
            import compression.zstd  # type: ignore  # noqa: F401

            return True
        except ImportError:
            pass
    try:
        import zstandard  # type: ignore  # noqa: F401

        return True
    except ImportError:
        return False


def detect_capabilities() -> list[str]:
    """Advertise transfer and compression capabilities supported by this node."""
    caps = ["chunk_push", "post_chunks", "range_pull", "delta_sync", "tar_gzip", "webui", "raw_curl"]
    if has_zstandard():
        caps.append("tar_zstd")
    return caps


def load_or_create_node_id(root_dir: Path, role: str) -> str:
    """Load or generate a stable node_id persisted under <root_dir>/.bridge_state/node.json."""
    state_dir = root_dir / STATE_DIR_NAME
    node_file = state_dir / "node.json"
    if node_file.is_file():
        try:
            data = json.loads(node_file.read_text(encoding="utf-8"))
            existing = data.get("node_id")
            if isinstance(existing, str) and existing.startswith(f"{role}-"):
                return existing
        except (OSError, json.JSONDecodeError):
            pass

    host_slug = "".join(
        ch if ch.isalnum() else "-" for ch in socket.gethostname().lower()
    ).strip("-")[:16] or "node"
    node_id = f"{role}-{host_slug}-{secrets.token_hex(4)}"
    state_dir.mkdir(parents=True, exist_ok=True)
    tmp_path = state_dir / f"node.json.{secrets.token_hex(4)}.tmp"
    payload = {
        "node_id": node_id,
        "role": role,
        "platform": platform.system(),
        "python": platform.python_version(),
    }
    tmp_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    os.replace(tmp_path, node_file)
    return node_id


@dataclass
class NodeConfig:
    """Runtime configuration for a local bridge node (inner or outer)."""

    role: str
    root_dir: Path
    secret: str
    host: str = "127.0.0.1"
    port: int = 8765
    tunnel_provider: str = "none"  # cloudflare | ngrok | none
    public_url: str | None = None
    name: str | None = None
    node_id: str | None = None
    allow_same_role: bool = False
    capabilities: list[str] = field(default_factory=detect_capabilities)

    def __post_init__(self) -> None:
        if self.role not in ("inner", "outer"):
            raise ValueError(f"Invalid role '{self.role}'; expected 'inner' or 'outer'.")
        self.root_dir = Path(self.root_dir).resolve()
        self.root_dir.mkdir(parents=True, exist_ok=True)
        if not self.name:
            self.name = f"{self.role}@{socket.gethostname()}"
        if not self.node_id:
            self.node_id = load_or_create_node_id(self.root_dir, self.role)
        if self.public_url:
            self.public_url = self.public_url.rstrip("/")
