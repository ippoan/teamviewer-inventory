export interface PcRow {
  name: string;
  tv_version: string | null;
  domain_joined: number;
  agent_version: number;
  first_seen: string;
  last_seen: string;
  last_ip: string | null;
}

export interface ReleaseRow {
  version: number;
  published_at: string;
  published_by: string;
}

const STALE_MS = 7 * 24 * 60 * 60 * 1000;

export function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

/** "15.48.4" 同士の比較。a<b なら負。 */
export function compareVersions(a: string, b: string): number {
  const pa = a.split(".").map(Number);
  const pb = b.split(".").map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d !== 0) return d;
  }
  return 0;
}

export function maxVersion(rows: PcRow[]): string | null {
  let max: string | null = null;
  for (const r of rows) {
    if (r.tv_version && (max === null || compareVersions(r.tv_version, max) > 0)) max = r.tv_version;
  }
  return max;
}

const CSP =
  "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'";

export function html(body: string): Response {
  return new Response(body, {
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "content-security-policy": CSP,
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
    },
  });
}

const STYLE = `
:root { color-scheme: light dark; --bg:#fff; --fg:#1b1b1b; --muted:#6b6b6b; --line:#ddd; --old:#fde2c8; --oldfg:#7a3b00; }
@media (prefers-color-scheme: dark) { :root { --bg:#16181b; --fg:#e8e8e8; --muted:#9a9a9a; --line:#333; --old:#4a2a10; --oldfg:#ffc58f; } }
body { background:var(--bg); color:var(--fg); font:14px/1.5 system-ui, sans-serif; margin:0 16px 32px; }
h1 { font-size:18px; } table { border-collapse:collapse; width:100%; max-width:960px; }
th, td { text-align:left; padding:6px 8px; border-bottom:1px solid var(--line); white-space:nowrap; }
th { color:var(--muted); font-weight:600; } td.num { font-variant-numeric:tabular-nums; }
tr.old td.ver { background:var(--old); color:var(--oldfg); font-weight:600; }
tr.stale { opacity:.45; } .muted { color:var(--muted); } button { font:inherit; }
.wrap { overflow-x:auto; } textarea { width:100%; max-width:960px; height:320px; font:12px/1.4 ui-monospace, monospace; }
`;

export function listPage(rows: PcRow[], nowMs: number): string {
  const max = maxVersion(rows);
  const trs = rows
    .map((r) => {
      const old = r.tv_version !== null && max !== null && compareVersions(r.tv_version, max) < 0;
      const stale = nowMs - Date.parse(r.last_seen) > STALE_MS;
      const cls = [old ? "old" : "", stale ? "stale" : ""].filter(Boolean).join(" ");
      return `<tr class="${cls}">
<td>${escapeHtml(r.name)}</td>
<td class="ver num">${r.tv_version === null ? '<span class="muted">未インストール</span>' : escapeHtml(r.tv_version)}</td>
<td>${r.domain_joined ? "参加" : "外"}</td>
<td class="num">${r.agent_version}</td>
<td class="num">${escapeHtml(r.last_seen.replace("T", " ").slice(0, 16))}Z</td>
<td class="num">${escapeHtml(r.first_seen.slice(0, 10))}</td>
<td><button data-name="${escapeHtml(r.name)}">削除</button></td>
</tr>`;
    })
    .join("");
  return `<!doctype html><html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>TeamViewer Inventory</title><style>${STYLE}</style></head><body>
<h1>TeamViewer の版 (${rows.length} 台)</h1>
<p class="muted">最新の版: ${max === null ? "-" : escapeHtml(max)}。色付き = 最新より古い版。薄い行 = 最終送信が 7 日より前。<a href="/admin">本体スクリプトの公開</a></p>
<div class="wrap"><table>
<thead><tr><th>PC 名</th><th>TeamViewer</th><th>ドメイン</th><th>本体の版</th><th>最終送信 (UTC)</th><th>初回</th><th></th></tr></thead>
<tbody>${trs}</tbody></table></div>
<script>
document.querySelectorAll("button[data-name]").forEach(function (b) {
  b.addEventListener("click", async function () {
    var n = b.getAttribute("data-name");
    if (!confirm(n + " を一覧から消しますか")) return;
    var r = await fetch("/api/pcs/" + encodeURIComponent(n), { method: "DELETE" });
    if (r.ok) location.reload(); else alert("削除できませんでした: " + r.status);
  });
});
</script></body></html>`;
}

export function adminPage(releases: ReleaseRow[], email: string): string {
  const trs = releases
    .map(
      (r) =>
        `<tr><td class="num">${r.version}</td><td class="num">${escapeHtml(r.published_at)}</td><td>${escapeHtml(r.published_by)}</td></tr>`,
    )
    .join("");
  return `<!doctype html><html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Agent Publish</title><style>${STYLE}</style></head><body>
<h1>本体スクリプトの公開</h1>
<p class="muted">${escapeHtml(email)} として操作中。公開すると版が 1 つ上がり、次のログオンから全端末がこの本体を実行します。<a href="/">一覧へ戻る</a></p>
<p><input type="file" id="file" accept=".ps1,text/plain"></p>
<p><textarea id="script" placeholder="本体スクリプト (.ps1) を貼るか、上でファイルを選ぶ" spellcheck="false"></textarea></p>
<p>認証アプリの 6 桁: <input id="totp" inputmode="numeric" autocomplete="one-time-code" maxlength="6" size="8">
<button id="go">公開する</button> <span id="msg"></span></p>
<h2 style="font-size:16px">公開した版</h2>
<div class="wrap"><table><thead><tr><th>版</th><th>公開日時 (UTC)</th><th>公開した人</th></tr></thead><tbody>${trs}</tbody></table></div>
<script>
var fileBytes = null;
document.getElementById("file").addEventListener("change", async function (e) {
  var f = e.target.files[0]; if (!f) return;
  fileBytes = new Uint8Array(await f.arrayBuffer());
  document.getElementById("script").value = new TextDecoder().decode(fileBytes);
});
document.getElementById("script").addEventListener("input", function () { fileBytes = null; });
document.getElementById("go").addEventListener("click", async function () {
  var msg = document.getElementById("msg");
  var code = document.getElementById("totp").value.trim();
  if (!/^\\d{6}$/.test(code)) { msg.textContent = "6 桁を入れてください"; return; }
  if (!confirm("全端末に配る本体を公開します。よろしいですか")) return;
  var body = fileBytes || new TextEncoder().encode(document.getElementById("script").value);
  msg.textContent = "送信中…";
  var r = await fetch("/admin/agent", { method: "POST", headers: { "content-type": "text/plain; charset=utf-8", "x-totp": code }, body: body });
  var j = await r.json().catch(function () { return {}; });
  if (r.ok) { msg.textContent = "版 " + j.version + " を公開しました"; setTimeout(function () { location.reload(); }, 1200); }
  else msg.textContent = "失敗 (" + r.status + "): " + (j.error || "");
  document.getElementById("totp").value = "";
});
</script></body></html>`;
}
