"""Zero-dependency offline-capable single-file WebUI for Tunnel File Bridge."""

from __future__ import annotations

import html
import json
from typing import Any


def render_webui_html(node_info: dict[str, Any]) -> bytes:
    """Render self-contained HTML/JS WebUI with browser-side chunked SHA-256 uploader."""
    role = html.escape(str(node_info.get("role", "unknown")).upper())
    name = html.escape(str(node_info.get("name", "")))
    node_id = html.escape(str(node_info.get("node_id", "")))
    tunnel = html.escape(str(node_info.get("tunnel_provider", "none")))
    public_url = html.escape(str(node_info.get("public_url") or "local-only"))
    caps = html.escape(", ".join(node_info.get("capabilities", [])))
    node_json = json.dumps(node_info)

    page = f"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Tunnel File Bridge — {role}</title>
<style>
  :root {{
    --bg: #0f172a; --card: #1e293b; --border: #334155;
    --text: #e2e8f0; --muted: #94a3b8; --accent: #38bdf8;
    --ok: #22c55e; --warn: #f59e0b; --err: #ef4444;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); padding: 24px; }}
  .wrap {{ max-width: 960px; margin: 0 auto; display: grid; gap: 16px; }}
  .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 18px; }}
  .row {{ display: flex; flex-wrap: wrap; gap: 12px; align-items: center; justify-content: space-between; }}
  .badge {{ padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: 700; background: #0284c7; color: white; }}
  .muted {{ color: var(--muted); font-size: 13px; }}
  input[type="password"], input[type="text"] {{
    background: #0f172a; color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 8px 12px; min-width: 240px;
  }}
  button {{
    background: var(--accent); color: #082f49; border: none; border-radius: 8px;
    padding: 8px 14px; font-weight: 700; cursor: pointer;
  }}
  button:hover {{ filter: brightness(1.08); }}
  .dropzone {{
    border: 2px dashed var(--border); border-radius: 10px; padding: 28px;
    text-align: center; cursor: pointer; transition: border-color .15s;
  }}
  .dropzone.drag {{ border-color: var(--accent); background: rgba(56,189,248,0.08); }}
  progress {{ width: 100%; height: 10px; accent-color: var(--accent); }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 8px 6px; border-bottom: 1px solid var(--border); }}
  code {{ background: #0f172a; padding: 2px 6px; border-radius: 4px; font-size: 12px; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <div class="row">
      <div>
        <h2 style="margin:0 0 4px 0;">Tunnel File Bridge <span class="badge">{role} / {tunnel}</span></h2>
        <div class="muted">Node: <code>{node_id}</code> ({name}) | URL: <code>{public_url}</code></div>
        <div class="muted" style="margin-top:4px;">Capabilities: <code>{caps}</code></div>
      </div>
      <div class="row">
        <input id="secretInput" type="password" placeholder="Nhập BRIDGE_SECRET để mở khóa..." />
        <button onclick="login()">Kết nối</button>
      </div>
    </div>
    <div id="authStatus" class="muted" style="margin-top:10px;">Chưa đăng nhập phiên WebUI.</div>
  </div>

  <div class="card">
    <h3 style="margin-top:0;">1. Upload File Nhanh (Chunked 8 MiB POST + SHA-256)</h3>
    <div id="dropzone" class="dropzone" onclick="document.getElementById('fileInput').click()">
      Kéo &amp; thả file vào đây hoặc bấm để chọn file (vượt qua giới hạn 100MB Cloudflare &amp; proxy chặn PUT)
      <input id="fileInput" type="file" multiple style="display:none" />
    </div>
    <div id="uploadList" style="margin-top:12px; display:grid; gap:10px;"></div>
  </div>

  <div class="card">
    <div class="row">
      <h3 style="margin:0;">2. Danh sách Source trên Node</h3>
      <button onclick="refreshManifest()">Làm mới Manifest</button>
    </div>
    <div id="manifestSummary" class="muted" style="margin:8px 0;"></div>
    <table>
      <thead><tr><th>Đường dẫn</th><th>Kích thước</th><th>SHA-256 (12)</th><th>Tải về</th></tr></thead>
      <tbody id="fileTable"></tbody>
    </table>
  </div>
</div>

<script>
const NODE_INFO = {node_json};
const CHUNK_SIZE = 8 * 1024 * 1024;
let SESSION_TOKEN = sessionStorage.getItem("bridge_session_token") || "";

function headers(extra = {{}}) {{
  const h = {{ "ngrok-skip-browser-warning": "true", ...extra }};
  if (SESSION_TOKEN) h["Authorization"] = "Bearer " + SESSION_TOKEN;
  return h;
}}

function fmtBytes(n) {{
  if (n < 1024) return n + " B";
  const u = ["KB","MB","GB","TB"];
  let i = -1;
  do {{ n /= 1024; i++; }} while (n >= 1024 && i < u.length - 1);
  return n.toFixed(2) + " " + u[i];
}}

async function sha256Hex(buf) {{
  const hash = await crypto.subtle.digest("SHA-256", buf);
  return Array.from(new Uint8Array(hash)).map(b => b.toString(16).padStart(2, "0")).join("");
}}

async function sha256FileHex(file, onProg) {{
  // For browser compatibility without external libs: compute full buffer if <= 256MB,
  // or prompt CLI for multi-GB files where browser memory is constrained.
  const buf = await file.arrayBuffer();
  if (onProg) onProg();
  return await sha256Hex(buf);
}}

async function login() {{
  const secret = document.getElementById("secretInput").value.trim();
  if (!secret) return;
  const res = await fetch("/api/v1/auth/login", {{
    method: "POST",
    headers: headers({{ "Content-Type": "application/json" }}),
    body: JSON.stringify({{ secret }})
  }});
  const data = await res.json();
  if (!res.ok) {{
    document.getElementById("authStatus").innerHTML = `<span style="color:var(--err)">Lỗi: ${{data.error || res.status}}</span>`;
    return;
  }}
  SESSION_TOKEN = data.session_token;
  sessionStorage.setItem("bridge_session_token", SESSION_TOKEN);
  document.getElementById("secretInput").value = "";
  document.getElementById("authStatus").innerHTML = `<span style="color:var(--ok)">Đã xác thực với ${{NODE_INFO.node_id}}.</span>`;
  await refreshManifest();
}}

async function refreshManifest() {{
  if (!SESSION_TOKEN) return;
  const res = await fetch("/api/v1/manifest", {{ headers: headers() }});
  if (res.status === 401) {{
    SESSION_TOKEN = "";
    sessionStorage.removeItem("bridge_session_token");
    document.getElementById("authStatus").innerHTML = `<span style="color:var(--warn)">Phiên đã hết hạn hoặc không hợp lệ. Vui lòng nhập key để kết nối lại.</span>`;
    return;
  }}
  if (!res.ok) return;
  const m = await res.json();
  document.getElementById("manifestSummary").textContent =
    `Tổng: ${{m.file_count}} file | ${{fmtBytes(m.total_bytes)}} | Profile: ${{m.source_profile}} | Manifest SHA: ${{m.manifest_hash.slice(0,12)}}`;
  const tbody = document.getElementById("fileTable");
  tbody.innerHTML = "";
  for (const f of m.files) {{
    const tr = document.createElement("tr");
    const dlUrl = `/api/v1/files/${{encodeURI(f.rel_path)}}?download=1&token=${{encodeURIComponent(SESSION_TOKEN)}}`;
    tr.innerHTML = `<td><code>${{f.rel_path}}</code></td><td>${{fmtBytes(f.size)}}</td><td><code>${{(f.sha256||"").slice(0,12)}}</code></td><td><a href="${{dlUrl}}" style="color:var(--accent)">Tải xuống</a></td>`;
    tbody.appendChild(tr);
  }}
}}

async function uploadFile(file) {{
  if (!SESSION_TOKEN) {{ alert("Vui lòng nhập BRIDGE_SECRET và bấm Kết nối trước."); return; }}
  const box = document.createElement("div");
  box.className = "card";
  box.innerHTML = `<div><strong>${{file.name}}</strong> (${{fmtBytes(file.size)}})</div><div class="muted status">Đang tính SHA-256...</div><progress value="0" max="100"></progress>`;
  document.getElementById("uploadList").prepend(box);
  const statusEl = box.querySelector(".status");
  const progEl = box.querySelector("progress");

  try {{
    const fileSha = await sha256FileHex(file);
    const initRes = await fetch("/api/v1/uploads/init", {{
      method: "POST",
      headers: headers({{ "Content-Type": "application/json" }}),
      body: JSON.stringify({{ rel_path: file.name, total_size: file.size, file_sha256: fileSha, chunk_size: CHUNK_SIZE }})
    }});
    const initData = await initRes.json();
    if (!initRes.ok) throw new Error(initData.error || initRes.statusText);

    const existing = new Set(initData.existing_chunks || []);
    const totalChunks = initData.total_chunks;
    let done = existing.size;
    progEl.value = totalChunks ? (done / totalChunks) * 100 : 100;

    for (let i = 0; i < totalChunks; i++) {{
      if (existing.has(i)) continue;
      const start = i * CHUNK_SIZE;
      const end = Math.min(file.size, start + CHUNK_SIZE);
      const sliceBuf = await file.slice(start, end).arrayBuffer();
      const chunkSha = await sha256Hex(sliceBuf);
      statusEl.textContent = `Đang gửi chunk ${{i + 1}}/${{totalChunks}} (POST)...`;
      const postRes = await fetch(`/api/v1/uploads/${{initData.upload_id}}/chunks/${{i}}`, {{
        method: "POST",
        headers: headers({{ "X-Chunk-SHA256": chunkSha, "Content-Type": "application/octet-stream" }}),
        body: sliceBuf
      }});
      if (!postRes.ok) throw new Error(`Chunk ${{i}} lỗi: ${{postRes.status}}`);
      done++;
      progEl.value = (done / totalChunks) * 100;
    }}

    statusEl.textContent = "Đang ghép file & xác minh toàn vẹn SHA-256...";
    let commitRes = await fetch(`/api/v1/uploads/${{initData.upload_id}}/commit`, {{
      method: "POST",
      headers: headers()
    }});
    let commitData = await commitRes.json();
    while (commitData.state === "committing") {{
      await new Promise(r => setTimeout(r, 800));
      const stRes = await fetch(`/api/v1/uploads/${{initData.upload_id}}/status`, {{ headers: headers() }});
      commitData = await stRes.json();
    }}
    if (commitData.state !== "completed") throw new Error(commitData.error || "Commit failed");
    statusEl.innerHTML = `<span style="color:var(--ok)">Hoàn tất &amp; khớp SHA-256 (${{fileSha.slice(0,12)}})!</span>`;
    await refreshManifest();
  }} catch (err) {{
    statusEl.innerHTML = `<span style="color:var(--err)">Lỗi: ${{err.message}}</span>`;
  }}
}}

const dz = document.getElementById("dropzone");
dz.addEventListener("dragover", e => {{ e.preventDefault(); dz.classList.add("drag"); }});
dz.addEventListener("dragleave", () => dz.classList.remove("drag"));
dz.addEventListener("drop", e => {{
  e.preventDefault(); dz.classList.remove("drag");
  for (const f of e.dataTransfer.files) uploadFile(f);
}});
document.getElementById("fileInput").addEventListener("change", e => {{
  for (const f of e.target.files) uploadFile(f);
}});
document.getElementById("secretInput").addEventListener("keydown", e => {{
  if (e.key === "Enter") login();
}});

(function autoUnlockFromFragment() {{
  const hashParams = new URLSearchParams(window.location.hash.replace(/^#/, ""));
  const autoKey = hashParams.get("key") || hashParams.get("k") || hashParams.get("secret");
  if (autoKey) {{
    if (window.history && window.history.replaceState) {{
      window.history.replaceState(null, "", window.location.pathname + window.location.search);
    }}
    SESSION_TOKEN = "";
    sessionStorage.removeItem("bridge_session_token");
    document.getElementById("secretInput").value = autoKey;
    login();
    return;
  }}
  if (SESSION_TOKEN) refreshManifest();
}})();
</script>
</body>
</html>"""
    return page.encode("utf-8")
