import { BodyTooLarge, mediaTypeIs, readBodyCapped } from "./body";
import type { Env } from "./env";

export const MAX_REPORT_BYTES = 1024;
export const MAX_PCS = 200;

const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9-]{0,14}$/;
const VERSION_RE = /^\d{1,3}(\.\d{1,5}){1,3}$/;
const KEYS = ["agent_version", "domain_joined", "name", "tv_version"];

export interface Report {
  name: string;
  tv_version: string | null;
  domain_joined: boolean;
  agent_version: number;
}

/** 形を検査する。正しければ Report (name は大文字)、おかしければ短い理由の文字列。入力は echo しない。 */
export function validateReport(v: unknown): Report | string {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return "body must be an object";
  const keys = Object.keys(v).sort();
  if (keys.length !== KEYS.length || keys.some((k, i) => k !== KEYS[i])) {
    return "keys must be exactly name, tv_version, domain_joined, agent_version";
  }
  const o = v as Record<string, unknown>;
  if (typeof o.name !== "string" || !NAME_RE.test(o.name) || /^\d+$/.test(o.name)) {
    return "invalid name";
  }
  if (o.tv_version !== null && (typeof o.tv_version !== "string" || !VERSION_RE.test(o.tv_version))) {
    return "invalid tv_version";
  }
  if (typeof o.domain_joined !== "boolean") return "invalid domain_joined";
  if (
    typeof o.agent_version !== "number" ||
    !Number.isInteger(o.agent_version) ||
    o.agent_version < 1 ||
    o.agent_version > 1_000_000
  ) {
    return "invalid agent_version";
  }
  return {
    name: o.name.toUpperCase(),
    tv_version: o.tv_version,
    domain_joined: o.domain_joined,
    agent_version: o.agent_version,
  };
}

function text(status: number, msg: string): Response {
  return new Response(msg, { status, headers: { "content-type": "text/plain; charset=utf-8" } });
}

export async function handleReport(req: Request, env: Env): Promise<Response> {
  const ip = req.headers.get("CF-Connecting-IP") ?? "unknown";
  const { success } = await env.REPORT_LIMIT.limit({ key: ip });
  if (!success) return text(429, "too many requests");

  if (!mediaTypeIs(req, "application/json")) return text(415, "content-type must be application/json");

  let raw: Uint8Array;
  try {
    raw = await readBodyCapped(req, MAX_REPORT_BYTES);
  } catch (e) {
    if (e instanceof BodyTooLarge) return text(413, "body too large");
    throw e;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(raw));
  } catch {
    return text(400, "invalid json");
  }
  const r = validateReport(parsed);
  if (typeof r === "string") return text(400, r);

  const now = new Date().toISOString();
  // 既存の名前は常に更新、新しい名前は行数が上限未満のときだけ入れる (1 文で判定して競合しない)。
  const res = await env.DB.prepare(
    `INSERT INTO pcs (name, tv_version, domain_joined, agent_version, first_seen, last_seen, last_ip)
     SELECT ?1, ?2, ?3, ?4, ?5, ?5, ?6
     WHERE EXISTS (SELECT 1 FROM pcs WHERE name = ?1) OR (SELECT COUNT(*) FROM pcs) < ?7
     ON CONFLICT(name) DO UPDATE SET
       tv_version = excluded.tv_version,
       domain_joined = excluded.domain_joined,
       agent_version = excluded.agent_version,
       last_seen = excluded.last_seen,
       last_ip = excluded.last_ip`,
  )
    .bind(r.name, r.tv_version, r.domain_joined ? 1 : 0, r.agent_version, now, ip === "unknown" ? null : ip, MAX_PCS)
    .run();
  if (res.meta.changes === 0) return text(409, "registration limit reached");
  return new Response(null, { status: 204 });
}
