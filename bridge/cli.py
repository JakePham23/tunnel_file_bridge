"""Command-line interface for Tunnel File Bridge (serve, handshake, push, pull, sync, doctor)."""

from __future__ import annotations

import argparse
import os
import platform
import secrets
import shutil
import signal
import sys
import threading
import time
from pathlib import Path
from typing import Any

from .client import BridgeClient
from .config import DEFAULT_CHUNK_SIZE, DEFAULT_WORKERS, NodeConfig, detect_capabilities
from .manifest import diff_manifests, scan_source_manifest
from .security import build_share_url, decode_invite_token, encode_invite_token, parse_share_input, secret_fingerprint
from .server import BridgeHTTPServer
from .tunnels import TunnelHandle, start_cloudflare_tunnel, start_ngrok_tunnel


def _fmt_bytes(num: int) -> str:
    val = float(num)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0 or unit == "TB":
            return f"{val:.2f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{num} B"


def _progress_printer(done: int, total: int, label: str) -> None:
    pct = 100.0 if total == 0 else (done / total) * 100.0
    sys.stdout.write(f"\r  [{pct:5.1f}%] {label} ({_fmt_bytes(done)} / {_fmt_bytes(total)})")
    sys.stdout.flush()
    if done >= total:
        sys.stdout.write("\n")


def _resolve_peer_and_secret(args: argparse.Namespace) -> tuple[str, str, dict[str, Any] | None]:
    invite_data: dict[str, Any] | None = None
    parsed_secret: str | None = None
    peer_url = getattr(args, "peer", None)
    if peer_url:
        peer_url, parsed_secret = parse_share_input(peer_url)
    if getattr(args, "invite", None):
        invite_data = decode_invite_token(args.invite)
        peer_url = peer_url or invite_data["url"]
    if not peer_url:
        raise ValueError("Cần truyền --peer <URL> hoặc --invite <bridge1:...>")

    secret = getattr(args, "secret", None) or os.environ.get("BRIDGE_SECRET") or parsed_secret
    if not secret and invite_data and invite_data.get("secret"):
        secret = str(invite_data["secret"])
    if not secret:
        raise ValueError("Cần truyền --secret <BRIDGE_SECRET> hoặc đặt biến môi trường BRIDGE_SECRET.")

    if invite_data and invite_data.get("secret_hint"):
        if secret_fingerprint(secret) != invite_data["secret_hint"]:
            raise ValueError("BRIDGE_SECRET không khớp với secret_hint trong invite token!")

    return peer_url.rstrip("/"), secret, invite_data


def _cmd_serve(args: argparse.Namespace) -> int:
    root_dir = Path(args.dir).resolve()
    secret = args.secret or os.environ.get("BRIDGE_SECRET") or secrets.token_urlsafe(18)

    tunnel_choice = args.tunnel
    if tunnel_choice == "auto":
        tunnel_choice = "cloudflare" if args.role == "inner" else "ngrok"

    config = NodeConfig(
        role=args.role,
        root_dir=root_dir,
        secret=secret,
        host=args.host,
        port=args.port,
        tunnel_provider=tunnel_choice,
        public_url=args.public_url,
        name=args.name,
        allow_same_role=args.allow_same_role,
    )

    server = BridgeHTTPServer((config.host, config.port), config)
    actual_port = int(server.server_address[1])
    config.port = actual_port

    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    tunnel_handle: TunnelHandle | None = None
    try:
        if tunnel_choice == "cloudflare":
            print(
                f"[*] Đang mở Cloudflare Tunnel (--protocol {args.cf_protocol}) tới 127.0.0.1:{actual_port}...",
                flush=True,
            )
            tunnel_handle = start_cloudflare_tunnel(
                actual_port,
                protocol=args.cf_protocol,
                named_token=args.cf_token,
                public_url=args.public_url,
            )
            config.public_url = tunnel_handle.public_url
        elif tunnel_choice == "ngrok":
            print(f"[*] Đang mở ngrok HTTP tunnel tới 127.0.0.1:{actual_port}...", flush=True)
            tunnel_handle = start_ngrok_tunnel(actual_port, domain=args.ngrok_domain)
            config.public_url = tunnel_handle.public_url
        else:
            config.public_url = config.public_url or f"http://{config.host}:{actual_port}"

        manifest = scan_source_manifest(root_dir, include_hashes=True)
        invite = encode_invite_token(
            url=config.public_url,
            role=config.role,
            node_id=str(config.node_id),
            name=str(config.name),
            tunnel_provider=config.tunnel_provider,
            secret=secret,
            include_secret=False,
        )
        share_url = build_share_url(config.public_url, secret)
        peer_role = "outer" if config.role == "inner" else "inner"

        print("\n" + "=" * 72, flush=True)
        print(f"  TUNNEL FILE BRIDGE READY  |  ROLE: {config.role.upper()} ({config.tunnel_provider})", flush=True)
        print("=" * 72, flush=True)
        print(f"  Node ID        : {config.node_id}", flush=True)
        print(f"  Public URL     : {config.public_url}", flush=True)
        print(f"  Share URL      : {share_url}", flush=True)
        print(f"  Local Dir      : {config.root_dir}", flush=True)
        print(
            f"  Source Profile : {manifest['source_profile']} ({manifest['file_count']} files, "
            f"{_fmt_bytes(manifest['total_bytes'])}, mode={manifest['recommended_mode']})",
            flush=True,
        )
        print(f"  Manifest Hash  : {manifest['manifest_hash'][:16]}...", flush=True)
        print(f"  BRIDGE_SECRET  : {secret}", flush=True)
        print(f"  Invite Token   : {invite}", flush=True)
        if config.tunnel_provider == "ngrok":
            print("  [!] Lưu ý ngrok Free: giới hạn egress 1 GB/tháng. File > 1 GB nên dùng Cloudflare.", flush=True)
        print("-" * 72, flush=True)
        print("  Cách nhanh trên máy đối tác (1 dòng):", flush=True)
        print(f"    python3 run.py \"{share_url}\"", flush=True)
        print("  Hoặc dùng CLI đầy đủ:", flush=True)
        print(f"    python3 bridge_cli.py sync --invite \"{invite}\" --role {peer_role} --secret \"{secret}\" --dir ./sync_dir --direction pull", flush=True)
        print("=" * 72, flush=True)
        print("  Nhấn Ctrl+C để dừng.\n", flush=True)

        stop_event = threading.Event()

        def _handle_sig(signum: int, frame: Any) -> None:
            stop_event.set()

        signal.signal(signal.SIGINT, _handle_sig)
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, _handle_sig)

        while not stop_event.is_set():
            time.sleep(0.5)
    finally:
        if tunnel_handle:
            tunnel_handle.stop()
        server.shutdown()
        server.server_close()
    return 0


def _connect_and_handshake(args: argparse.Namespace, local_dir: Path) -> tuple[NodeConfig, BridgeClient, dict[str, Any]]:
    peer_url, secret, _ = _resolve_peer_and_secret(args)
    local_cfg = NodeConfig(
        role=args.role,
        root_dir=local_dir,
        secret=secret,
        allow_same_role=getattr(args, "allow_same_role", False),
    )
    client = BridgeClient(
        peer_url,
        ca_bundle=getattr(args, "ca_bundle", None),
        insecure=getattr(args, "insecure", False),
        use_post_chunks=getattr(args, "use_post_chunks", False),
    )
    peer_resp = client.handshake(local_cfg, include_manifest=True)
    return local_cfg, client, peer_resp


def _cmd_handshake(args: argparse.Namespace) -> int:
    local_dir = Path(args.dir).resolve()
    local_cfg, client, peer_resp = _connect_and_handshake(args, local_dir)
    local_manifest = scan_source_manifest(local_dir, include_hashes=True)
    remote_manifest = client.get_remote_manifest()
    diff = diff_manifests(remote_manifest, local_manifest)

    print("\n[+] Xác thực 2 chiều (Mutual HMAC-SHA256) THÀNH CÔNG!")
    print(f"  Local Node   : {local_cfg.node_id} (role={local_cfg.role})")
    print(
        f"  Peer Node    : {peer_resp['node_id']} (role={peer_resp['role']}, tunnel={peer_resp['tunnel_provider']})"
    )
    print(f"  Capabilities : {', '.join(peer_resp.get('capabilities', []))}")
    print(
        f"  Peer Source  : {remote_manifest['source_profile']} ({remote_manifest['file_count']} files, "
        f"{_fmt_bytes(remote_manifest['total_bytes'])}, hash={remote_manifest['manifest_hash'][:12]})"
    )
    print(
        f"  Local Source : {local_manifest['source_profile']} ({local_manifest['file_count']} files, "
        f"{_fmt_bytes(local_manifest['total_bytes'])}, hash={local_manifest['manifest_hash'][:12]})"
    )
    print(
        f"  Delta (Pull) : in_sync={diff['in_sync']}, small={len(diff['to_transfer_small'])}, "
        f"large={len(diff['to_transfer_large'])}, unchanged={len(diff['unchanged'])}"
    )
    return 0


def _cmd_push(args: argparse.Namespace) -> int:
    src = Path(args.src).resolve()
    base_dir = src if src.is_dir() else src.parent
    _, client, _ = _connect_and_handshake(args, base_dir)
    chunk_bytes = int(args.chunk_mb * 1024 * 1024)

    if src.is_dir():
        res = client.sync_directory(
            src,
            direction="push",
            chunk_size=chunk_bytes,
            workers=args.workers,
            progress_cb=_progress_printer,
        )
        print(f"\n[+] Push directory hoàn tất & verified: {res}")
    else:
        remote_rel = args.remote_path or src.name
        res = client.push_file(
            src,
            remote_rel,
            chunk_size=chunk_bytes,
            workers=args.workers,
            progress_cb=_progress_printer,
        )
        print(
            f"\n[+] Push '{remote_rel}' THÀNH CÔNG: {_fmt_bytes(res['total_size'])} "
            f"trong {res['elapsed_sec']}s ({res['mbps']} MB/s, resumed={res['resumed_chunks']} chunks, sha256={res['sha256'][:12]})"
        )
    return 0


def _cmd_pull(args: argparse.Namespace) -> int:
    dst = Path(args.dst).resolve()
    _, client, _ = _connect_and_handshake(args, dst.parent)
    chunk_bytes = int(args.chunk_mb * 1024 * 1024)
    res = client.pull_file(
        args.remote_path,
        dst,
        chunk_size=chunk_bytes,
        workers=args.workers,
        progress_cb=_progress_printer,
    )
    print(
        f"\n[+] Pull '{args.remote_path}' -> '{dst}' THÀNH CÔNG: {_fmt_bytes(res['total_size'])} "
        f"trong {res['elapsed_sec']}s ({res['mbps']} MB/s, resumed={res['resumed_chunks']} chunks, sha256={res['sha256'][:12]})"
    )
    return 0


def _cmd_sync(args: argparse.Namespace) -> int:
    local_dir = Path(args.dir).resolve()
    _, client, _ = _connect_and_handshake(args, local_dir)
    chunk_bytes = int(args.chunk_mb * 1024 * 1024)
    res = client.sync_directory(
        local_dir,
        direction=args.direction,
        chunk_size=chunk_bytes,
        workers=args.workers,
        dry_run=args.dry_run,
        progress_cb=_progress_printer,
    )
    print(f"\n[+] Sync ({args.direction}) kết quả: {res}")
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    print("=== Tunnel File Bridge — Environment Doctor ===")
    print(f"Python       : {platform.python_version()} ({sys.executable})")
    print(f"OS           : {platform.system()} {platform.release()}")
    print(f"Capabilities : {', '.join(detect_capabilities())}")

    cf = shutil.which("cloudflared")
    ng = shutil.which("ngrok")
    print(f"cloudflared  : {cf or 'NOT FOUND (chỉ cần trên máy mở Cloudflare Tunnel)'}")
    print(f"ngrok        : {ng or 'NOT FOUND (tùy chọn trên máy mở ngrok)'}")

    http_p = os.environ.get("HTTP_PROXY") or os.environ.get("http_proxy")
    https_p = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
    no_p = os.environ.get("NO_PROXY") or os.environ.get("no_proxy")
    ssl_cert = os.environ.get("SSL_CERT_FILE") or os.environ.get("REQUESTS_CA_BUNDLE")
    print(f"HTTP_PROXY   : {http_p or '(unset)'}")
    print(f"HTTPS_PROXY  : {https_p or '(unset)'}")
    print(f"NO_PROXY     : {no_p or '(unset)'}")
    print(f"SSL_CERT_FILE: {ssl_cert or '(unset)'}")
    if http_p or https_p:
        print("  [TIP] Phát hiện proxy công ty: nếu proxy chặn PUT, thêm --use-post-chunks hoặc dùng WebUI.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bridge_cli.py",
        description="Tunnel File Bridge — truyền file nhanh, toàn vẹn giữa Máy trong (Cloudflare) và Máy ngoài (ngrok).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Chạy node server + mở tunnel (Cloudflare hoặc ngrok)")
    p_serve.add_argument("--role", required=True, choices=("inner", "outer"))
    p_serve.add_argument("--dir", default=".", help="Thư mục gốc chia sẻ / nhận file")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8765)
    p_serve.add_argument("--tunnel", default="auto", choices=("auto", "cloudflare", "ngrok", "none"))
    p_serve.add_argument("--cf-protocol", default="http2", choices=("http2", "auto", "quic"))
    p_serve.add_argument("--cf-token", default=None, help="Cloudflare Named Tunnel token (tùy chọn)")
    p_serve.add_argument("--ngrok-domain", default=None, help="ngrok static domain (tùy chọn)")
    p_serve.add_argument("--public-url", default=None, help="URL công khai nếu tự chạy tunnel bên ngoài")
    p_serve.add_argument("--secret", default=None, help="Shared secret (mặc định dùng BRIDGE_SECRET hoặc tự sinh)")
    p_serve.add_argument("--name", default=None)
    p_serve.add_argument("--allow-same-role", action="store_true")

    def _add_peer_args(p: argparse.ArgumentParser) -> None:
        p.add_argument("--peer", default=None, help="URL public của máy đối tác (https://...)")
        p.add_argument("--invite", default=None, help="Invite token bridge1:... từ lệnh serve")
        p.add_argument("--role", required=True, choices=("inner", "outer"))
        p.add_argument("--secret", default=None, help="BRIDGE_SECRET chia sẻ giữa 2 máy")
        p.add_argument("--allow-same-role", action="store_true")
        p.add_argument("--ca-bundle", default=None, help="Đường dẫn file PEM Root CA công ty (khi có SSL MITM)")
        p.add_argument("--insecure", action="store_true", help="Bỏ qua kiểm tra TLS cert (chỉ dùng khi debug proxy nội bộ)")
        p.add_argument("--use-post-chunks", action="store_true", help="Gửi chunk bằng POST thay cho PUT để vượt proxy chặn PUT")

    p_hs = sub.add_parser("handshake", help="Kiểm tra kết nối, xác thực 2 chiều và nhận diện source")
    _add_peer_args(p_hs)
    p_hs.add_argument("--dir", default=".", help="Thư mục local để đối chiếu manifest")

    p_push = sub.add_parser("push", help="Đẩy 1 file hoặc 1 thư mục sang máy đối tác")
    _add_peer_args(p_push)
    p_push.add_argument("--src", required=True, help="File hoặc thư mục nguồn")
    p_push.add_argument("--remote-path", default=None, help="Đường dẫn lưu trên máy nhận")
    p_push.add_argument("--chunk-mb", type=int, default=max(1, DEFAULT_CHUNK_SIZE // (1024 * 1024)))
    p_push.add_argument("--workers", type=int, default=DEFAULT_WORKERS)

    p_pull = sub.add_parser("pull", help="Kéo 1 file từ máy đối tác về máy hiện tại")
    _add_peer_args(p_pull)
    p_pull.add_argument("--remote-path", required=True, help="Đường dẫn file trên máy đối tác")
    p_pull.add_argument("--dst", required=True, help="Đường dẫn lưu trên máy hiện tại")
    p_pull.add_argument("--chunk-mb", type=int, default=max(1, DEFAULT_CHUNK_SIZE // (1024 * 1024)))
    p_pull.add_argument("--workers", type=int, default=DEFAULT_WORKERS)

    p_sync = sub.add_parser("sync", help="Đồng bộ thư mục theo delta (tar-batch file nhỏ + chunk song song file lớn)")
    _add_peer_args(p_sync)
    p_sync.add_argument("--dir", required=True, help="Thư mục local cần đồng bộ")
    p_sync.add_argument("--direction", required=True, choices=("push", "pull"))
    p_sync.add_argument("--dry-run", action="store_true")
    p_sync.add_argument("--chunk-mb", type=int, default=max(1, DEFAULT_CHUNK_SIZE // (1024 * 1024)))
    p_sync.add_argument("--workers", type=int, default=DEFAULT_WORKERS)

    sub.add_parser("doctor", help="Kiểm tra Python, cloudflared, ngrok và biến môi trường proxy")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "serve":
        return _cmd_serve(args)
    if args.command == "handshake":
        return _cmd_handshake(args)
    if args.command == "push":
        return _cmd_push(args)
    if args.command == "pull":
        return _cmd_pull(args)
    if args.command == "sync":
        return _cmd_sync(args)
    if args.command == "doctor":
        return _cmd_doctor(args)
    return 1
