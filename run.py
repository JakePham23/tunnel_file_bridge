#!/usr/bin/env python3
"""Simple single-script entrypoint for Tunnel File Bridge.

Run `python3 run.py` on both machines:
  - Machine A: choose [1] Host -> copy the single Share URL (`https://.../#key=...`)
  - Machine B: open the URL in a browser, OR choose [2] Connect and paste the URL.
"""

from __future__ import annotations

import argparse
import os
import secrets
import shutil
import signal
import sys
import threading
import time
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from bridge.client import BridgeClient, BridgeClientError  # noqa: E402
from bridge.config import DEFAULT_CHUNK_SIZE, DEFAULT_WORKERS, NodeConfig  # noqa: E402
from bridge.manifest import scan_source_manifest  # noqa: E402
from bridge.security import build_share_url, parse_share_input, safe_resolve_path  # noqa: E402
from bridge.server import BridgeHTTPServer  # noqa: E402
from bridge.tunnels import TunnelHandle, start_cloudflare_tunnel, start_ngrok_tunnel  # noqa: E402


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


def clean_path_input(raw: str) -> str:
    """Normalize a user-typed or drag-and-dropped file/directory path."""
    cleaned = raw.strip()
    if len(cleaned) >= 2 and cleaned[0] == cleaned[-1] and cleaned[0] in ("'", '"'):
        cleaned = cleaned[1:-1].strip()
    if os.name != "nt" and cleaned and not Path(cleaned).exists():
        unescaped = cleaned.replace("\\ ", " ")
        if Path(unescaped).exists():
            cleaned = unescaped
    return cleaned


def detect_opposite_role(client: BridgeClient) -> str:
    """Query peer /api/v1/challenge to automatically choose the opposite role."""
    st, info = client.request_json("GET", "/api/v1/challenge", use_auth=False)
    if st != 200:
        raise BridgeClientError(f"Không kiểm tra được thông tin máy Host (HTTP {st}).")
    host_role = str(info.get("role") or "inner").lower()
    return "outer" if host_role == "inner" else "inner"


def start_server_with_fallback(host: str, port: int, config: NodeConfig) -> BridgeHTTPServer:
    """Bind BridgeHTTPServer on the requested port, falling back to an ephemeral port if busy."""
    try:
        return BridgeHTTPServer((host, port), config)
    except OSError:
        if port == 0:
            raise
        return BridgeHTTPServer((host, 0), config)


def choose_tunnel_provider(requested: str, has_cf: bool, has_ngrok: bool, interactive: bool) -> str:
    """Resolve which tunnel provider to use based on installed binaries and user choice."""
    if requested != "auto":
        return requested

    if has_cf and has_ngrok:
        if not interactive:
            return "cloudflare"
        print("\nChọn công cụ mở tunnel:")
        print("  [1] Cloudflare Tunnel (mặc định - không giới hạn 1 GB/tháng)")
        print("  [2] ngrok (giới hạn Free 1 GB/tháng)")
        print("  [3] Không mở tunnel (chỉ chạy mạng LAN / localhost)")
        choice = input("Chọn [1]: ").strip()
        if choice == "2":
            return "ngrok"
        if choice == "3":
            return "none"
        return "cloudflare"

    if has_cf:
        return "cloudflare"
    if has_ngrok:
        return "ngrok"

    print("\n[!] Chưa tìm thấy 'cloudflared' hoặc 'ngrok' trong PATH.")
    print("    Cài nhanh trên macOS: brew install cloudflared")
    print("    Hoặc tải tại: https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/")
    if not interactive:
        return "none"
    ans = input("Tiếp tục chạy nội bộ (chỉ mạng LAN/localhost)? [Y/n]: ").strip().lower()
    if ans in ("n", "no"):
        raise RuntimeError("Đã hủy. Hãy cài 'cloudflared' (hoặc 'ngrok') rồi chạy lại.")
    return "none"


def _prompt_non_empty(prompt_text: str) -> str:
    while True:
        val = input(prompt_text).strip()
        if val:
            return val
        print("  [!] Không được để trống, vui lòng nhập lại.")


def _looks_like_share_input(arg: str) -> bool:
    lower = arg.strip().lower()
    return (
        lower.startswith(("http://", "https://", "bridge1:"))
        or ".trycloudflare.com" in lower
        or ".ngrok" in lower
        or "#key=" in lower
    )


def run_host(
    raw_dir: str | None = None,
    tunnel_pref: str = "auto",
    port: int = 8765,
    secret_opt: str | None = None,
    interactive: bool = True,
) -> int:
    """Start local HTTP server + tunnel and print a single Share URL."""
    if raw_dir is None:
        if interactive:
            entered = input("\nThư mục muốn chia sẻ / nhận file [Enter = thư mục hiện tại]: ")
            raw_dir = clean_path_input(entered) or "."
        else:
            raw_dir = "."
    else:
        raw_dir = clean_path_input(raw_dir) or "."

    root_dir = Path(raw_dir).expanduser().resolve()
    root_dir.mkdir(parents=True, exist_ok=True)

    has_cf = shutil.which("cloudflared") is not None
    has_ngrok = shutil.which("ngrok") is not None
    tunnel_choice = choose_tunnel_provider(tunnel_pref, has_cf, has_ngrok, interactive=interactive)

    role = "outer" if tunnel_choice == "ngrok" else "inner"
    secret = secret_opt or os.environ.get("BRIDGE_SECRET") or secrets.token_urlsafe(16)

    config = NodeConfig(
        role=role,
        root_dir=root_dir,
        secret=secret,
        host="127.0.0.1",
        port=port,
        tunnel_provider=tunnel_choice,
    )

    server = start_server_with_fallback(config.host, config.port, config)
    actual_port = int(server.server_address[1])
    config.port = actual_port

    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    tunnel_handle: TunnelHandle | None = None
    try:
        if tunnel_choice == "cloudflare":
            print(f"\n[*] Đang mở Cloudflare Tunnel (--protocol http2) tới 127.0.0.1:{actual_port}...", flush=True)
            tunnel_handle = start_cloudflare_tunnel(actual_port, protocol="http2")
            config.public_url = tunnel_handle.public_url
        elif tunnel_choice == "ngrok":
            print(f"\n[*] Đang mở ngrok tunnel tới 127.0.0.1:{actual_port}...", flush=True)
            tunnel_handle = start_ngrok_tunnel(actual_port)
            config.public_url = tunnel_handle.public_url
        else:
            config.public_url = f"http://127.0.0.1:{actual_port}"

        manifest = scan_source_manifest(root_dir, include_hashes=False)
        share_url = build_share_url(config.public_url, secret)

        print("\n" + "=" * 72, flush=True)
        print(f"  SẴN SÀNG CHIA SẺ  |  {config.tunnel_provider.upper()} ({config.role})", flush=True)
        print("=" * 72, flush=True)
        print(f"  Thư mục   : {config.root_dir}", flush=True)
        print(f"  Hiện có   : {manifest['file_count']} file ({_fmt_bytes(manifest['total_bytes'])})", flush=True)
        print("-" * 72, flush=True)
        print("  COPY 1 DÒNG URL NÀY GỬI CHO MÁY KIA:", flush=True)
        print(f"\n    {share_url}\n", flush=True)
        print("-" * 72, flush=True)
        print("  Máy kia có thể:", flush=True)
        print("    - Dán thẳng URL vào trình duyệt (tự mở khóa, kéo-thả / tải ngay)", flush=True)
        print("    - Hoặc chạy `python3 run.py` -> chọn [2] -> dán URL để sync thư mục / file lớn", flush=True)
        if config.tunnel_provider == "ngrok":
            print("  [!] Lưu ý ngrok Free: giới hạn 1 GB/tháng. File lớn hơn nên host bằng cloudflared.", flush=True)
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


def _print_remote_files(files: list[dict[str, Any]]) -> None:
    if not files:
        print("\n  (Thư mục bên Host hiện đang trống.)")
        return
    print(f"\n  Danh sách file bên Host ({len(files)} file):")
    for idx, f in enumerate(files, start=1):
        print(f"    [{idx:2d}] {f['rel_path']}  ({_fmt_bytes(int(f['size']))})")


def run_connect(
    raw_url: str | None = None,
    secret_opt: str | None = None,
    ca_bundle: str | None = None,
    insecure: bool = False,
    use_post_chunks: bool = False,
) -> int:
    """Connect to a Host Share URL and provide an interactive transfer menu."""
    if not raw_url:
        raw_url = _prompt_non_empty("\nDán Share URL từ máy Host: ")

    peer_url, parsed_secret = parse_share_input(raw_url)
    secret = secret_opt or parsed_secret or os.environ.get("BRIDGE_SECRET")
    if not secret:
        secret = _prompt_non_empty("Nhập key (BRIDGE_SECRET): ")

    print(f"\n[*] Đang kết nối tới {peer_url} ...")
    client = BridgeClient(
        peer_url,
        ca_bundle=ca_bundle,
        insecure=insecure,
        use_post_chunks=use_post_chunks,
    )
    local_role = detect_opposite_role(client)
    local_cfg = NodeConfig(
        role=local_role,
        root_dir=Path.cwd(),
        secret=secret,
        allow_same_role=True,
    )
    peer_resp = client.handshake(local_cfg, include_manifest=False)
    remote_manifest = client.get_remote_manifest()
    files: list[dict[str, Any]] = remote_manifest.get("files", [])

    print(
        f"[+] Đã kết nối: {peer_resp.get('name', peer_resp.get('node_id'))} "
        f"| {remote_manifest['file_count']} file ({_fmt_bytes(remote_manifest['total_bytes'])})"
    )

    while True:
        print("\n--- Chọn thao tác ---")
        print("  [1] Kéo toàn bộ thư mục về máy này (Sync Pull)")
        print("  [2] Đẩy 1 file hoặc thư mục lên máy kia (Push)")
        print("  [3] Tải 1 file cụ thể về máy này (Pull)")
        print("  [4] Xem danh sách file bên kia")
        print("  [0] Thoát")
        choice = input("Chọn [1]: ").strip() or "1"

        if choice == "0":
            return 0

        try:
            if choice == "4":
                remote_manifest = client.get_remote_manifest()
                files = remote_manifest.get("files", [])
                _print_remote_files(files)
                continue

            if choice == "1":
                entered_dir = clean_path_input(input("Lưu vào thư mục [./bridge_downloads]: "))
                dst_dir = Path(entered_dir or "./bridge_downloads").expanduser().resolve()
                dst_dir.mkdir(parents=True, exist_ok=True)
                res = client.sync_directory(
                    dst_dir,
                    direction="pull",
                    chunk_size=DEFAULT_CHUNK_SIZE,
                    workers=DEFAULT_WORKERS,
                    progress_cb=_progress_printer,
                )
                print(f"\n[+] Sync Pull hoàn tất vào '{dst_dir}': {res}")
                continue

            if choice == "2":
                src_raw = clean_path_input(_prompt_non_empty("Đường dẫn file hoặc thư mục muốn gửi (có thể kéo-thả): "))
                src_path = Path(src_raw).expanduser().resolve()
                if not src_path.exists():
                    print(f"  [!] Không tìm thấy: {src_path}")
                    continue
                if src_path.is_dir():
                    res = client.sync_directory(
                        src_path,
                        direction="push",
                        chunk_size=DEFAULT_CHUNK_SIZE,
                        workers=DEFAULT_WORKERS,
                        progress_cb=_progress_printer,
                    )
                    print(f"\n[+] Push thư mục hoàn tất: {res}")
                else:
                    res = client.push_file(
                        src_path,
                        src_path.name,
                        chunk_size=DEFAULT_CHUNK_SIZE,
                        workers=DEFAULT_WORKERS,
                        progress_cb=_progress_printer,
                    )
                    print(
                        f"\n[+] Push '{src_path.name}' thành công: {_fmt_bytes(res['total_size'])} "
                        f"({res['mbps']} MB/s, sha256={res['sha256'][:12]})"
                    )
                continue

            if choice == "3":
                if not files:
                    remote_manifest = client.get_remote_manifest()
                    files = remote_manifest.get("files", [])
                _print_remote_files(files)
                if not files:
                    continue
                pick = _prompt_non_empty("Nhập số thứ tự hoặc tên file cần tải: ")
                if pick.isdigit() and 1 <= int(pick) <= len(files):
                    remote_rel = str(files[int(pick) - 1]["rel_path"])
                else:
                    remote_rel = pick
                entered_dir = clean_path_input(input("Lưu vào thư mục [./bridge_downloads]: "))
                dst_dir = Path(entered_dir or "./bridge_downloads").expanduser().resolve()
                dst_dir.mkdir(parents=True, exist_ok=True)
                _, dst_path = safe_resolve_path(dst_dir, remote_rel)
                dst_path.parent.mkdir(parents=True, exist_ok=True)
                res = client.pull_file(
                    remote_rel,
                    dst_path,
                    chunk_size=DEFAULT_CHUNK_SIZE,
                    workers=DEFAULT_WORKERS,
                    progress_cb=_progress_printer,
                )
                print(
                    f"\n[+] Tải '{remote_rel}' -> '{dst_path}' thành công: {_fmt_bytes(res['total_size'])} "
                    f"({res['mbps']} MB/s, sha256={res['sha256'][:12]})"
                )
                continue

            print("  [!] Lựa chọn không hợp lệ.")
        except (BridgeClientError, ValueError, FileNotFoundError, OSError) as exc:
            print(f"\n  [Lỗi] {exc}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="run.py",
        description="Tunnel File Bridge — chạy 1 script trên mỗi máy, copy 1 Share URL là truyền file.",
    )
    parser.add_argument(
        "target",
        nargs="?",
        help="Chế độ ('host' | 'connect') hoặc dán thẳng Share URL (https://.../#key=...)",
    )
    parser.add_argument(
        "extra",
        nargs="?",
        help="Thư mục chia sẻ (với 'host') hoặc Share URL (với 'connect')",
    )
    parser.add_argument(
        "--tunnel",
        default="auto",
        choices=("auto", "cloudflare", "ngrok", "none"),
        help="Chọn tunnel cho Host (mặc định: auto ưu tiên cloudflared)",
    )
    parser.add_argument("--port", type=int, default=8765, help="Port local (mặc định: 8765)")
    parser.add_argument("--secret", default=None, help="Đặt mật khẩu tùy chọn (mặc định: tự sinh)")
    parser.add_argument("--ca-bundle", default=None, help="Đường dẫn file PEM Root CA công ty (khi có SSL MITM)")
    parser.add_argument("--insecure", action="store_true", help="Bỏ qua kiểm tra TLS cert (chỉ dùng khi debug proxy nội bộ)")
    parser.add_argument("--use-post-chunks", action="store_true", help="Gửi chunk bằng POST thay cho PUT để vượt proxy chặn PUT")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.target is None:
            print("=== Tunnel File Bridge ===")
            print("  [1] Mở máy này làm Host (tạo 1 URL chia sẻ / nhận file)")
            print("  [2] Kết nối tới máy kia (dán URL từ Host)")
            mode = input("Chọn [1/2]: ").strip()
            if mode == "1":
                return run_host(
                    raw_dir=None,
                    tunnel_pref=args.tunnel,
                    port=args.port,
                    secret_opt=args.secret,
                    interactive=True,
                )
            if mode == "2":
                return run_connect(
                    secret_opt=args.secret,
                    ca_bundle=args.ca_bundle,
                    insecure=args.insecure,
                    use_post_chunks=args.use_post_chunks,
                )
            print("[!] Vui lòng chọn 1 hoặc 2.")
            return 1

        target = args.target.strip()
        if target.lower() == "host":
            return run_host(
                raw_dir=args.extra,
                tunnel_pref=args.tunnel,
                port=args.port,
                secret_opt=args.secret,
                interactive=(args.extra is None),
            )
        if target.lower() == "connect":
            return run_connect(
                raw_url=args.extra,
                secret_opt=args.secret,
                ca_bundle=args.ca_bundle,
                insecure=args.insecure,
                use_post_chunks=args.use_post_chunks,
            )
        if _looks_like_share_input(target):
            return run_connect(
                raw_url=target,
                secret_opt=args.secret,
                ca_bundle=args.ca_bundle,
                insecure=args.insecure,
                use_post_chunks=args.use_post_chunks,
            )

        # Fallback: treat target as a directory path for Host mode
        return run_host(
            raw_dir=target,
            tunnel_pref=args.tunnel,
            port=args.port,
            secret_opt=args.secret,
            interactive=False,
        )
    except (KeyboardInterrupt, EOFError):
        print("\n[*] Đã dừng.")
        return 0
    except (BridgeClientError, ValueError, RuntimeError, OSError) as exc:
        print(f"\n[Lỗi] {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
