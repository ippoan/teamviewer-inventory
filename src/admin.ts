import type { AccessClaims } from "./access";
import { bytesToB64 } from "./b64";
import { BodyTooLarge, mediaTypeIs, readBodyCapped } from "./body";
import type { Env } from "./env";
import { importSigningKey, signAgent } from "./sign";
import { matchTotp } from "./totp";

export const MAX_SCRIPT_BYTES = 64 * 1024;

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });
}

/**
 * POST /admin/agent — 新しい版の本体スクリプトを公開する。
 * 1 段目 (Access の JWT) は呼び出し側で済ませてある。ここでは 2 段目の TOTP と本文の検査、署名、保存。
 *   本文: content-type text/plain、UTF-8、64 KB まで
 *   ヘッダ X-TOTP: 6 桁 (独自ヘッダなので、別 origin のページからは preflight 無しに送れない)
 */
export async function handlePublish(req: Request, env: Env, who: AccessClaims): Promise<Response> {
  if (!env.ADMIN_TOTP_SECRET) return json(403, { error: "totp not configured" });
  if (!env.AGENT_SIGNING_KEY) return json(503, { error: "signing key not configured" });

  const origin = req.headers.get("Origin");
  if (origin !== null && origin !== new URL(req.url).origin) return json(403, { error: "bad origin" });

  const { success } = await env.ADMIN_LIMIT.limit({ key: who.email });
  if (!success) return json(429, { error: "too many attempts" });

  if (!mediaTypeIs(req, "text/plain")) return json(415, { error: "content-type must be text/plain" });

  let raw: Uint8Array;
  try {
    raw = await readBodyCapped(req, MAX_SCRIPT_BYTES);
  } catch (e) {
    if (e instanceof BodyTooLarge) return json(413, { error: "script too large (max 64 KB)" });
    throw e;
  }
  let script: string;
  try {
    script = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(raw);
  } catch {
    return json(400, { error: "script must be UTF-8 text" });
  }
  if (script.trim().length === 0) return json(400, { error: "script is empty" });
  if (script.includes("\u0000")) return json(400, { error: "script must not contain NUL" });

  const code = req.headers.get("X-TOTP") ?? "";
  let step: number | null;
  try {
    step = await matchTotp(env.ADMIN_TOTP_SECRET, code);
  } catch {
    return json(403, { error: "totp not configured" });
  }
  if (step === null) return json(403, { error: "wrong code" });

  // 同じ刻み (とそれより前) の再利用を拒否する。1 文の条件付き UPDATE なので同時送信でも 1 回しか通らない。
  const used = await env.DB.prepare(
    "UPDATE admin_state SET value = ?1 WHERE key = 'totp_last_step' AND value < ?1",
  )
    .bind(step)
    .run();
  if (used.meta.changes === 0) return json(403, { error: "code already used" });

  const row = await env.DB.prepare("SELECT COALESCE(MAX(version), 0) + 1 AS next FROM agent_releases").first<{
    next: number;
  }>();
  const version = row!.next;
  const bytes = new TextEncoder().encode(script);
  let key: CryptoKey;
  try {
    key = await importSigningKey(env.AGENT_SIGNING_KEY);
  } catch {
    return json(503, { error: "signing key is invalid" });
  }
  const sig = bytesToB64(await signAgent(key, version, bytes));
  const now = new Date().toISOString();
  try {
    await env.DB.prepare(
      "INSERT INTO agent_releases (version, script, sig, published_at, published_by) VALUES (?1, ?2, ?3, ?4, ?5)",
    )
      .bind(version, script, sig, now, who.email)
      .run();
  } catch {
    return json(409, { error: "another publish happened at the same time; retry" });
  }
  return json(201, { version, published_at: now });
}

/** GET /agent/latest — 最新の版の封筒。版が無ければ 404。 */
export async function handleLatest(env: Env): Promise<Response> {
  const row = await env.DB.prepare(
    "SELECT version, script, sig FROM agent_releases ORDER BY version DESC LIMIT 1",
  ).first<{ version: number; script: string; sig: string }>();
  if (!row) return json(404, { error: "no agent published" });
  return json(200, {
    version: row.version,
    script: bytesToB64(new TextEncoder().encode(row.script)),
    sig: row.sig,
  });
}
