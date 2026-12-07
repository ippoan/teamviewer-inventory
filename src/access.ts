/**
 * Cloudflare Access JWT の検証 (ippoan/ref-files-worker の src/lib/cf-access-jwt.ts を写したもの)。
 *
 * Access は RS256 の assertion を `Cf-Access-Jwt-Assertion` ヘッダで渡す。
 * `https://<team>/cdn-cgi/access/certs` の JWKS から kid の合う鍵を取り、
 * 署名・iss・aud・exp を確かめる。
 *
 * ref-files-worker と違い、テスト用の「署名を信じる」分岐は持たない。
 * vars (ACCESS_TEAM_DOMAIN / ACCESS_AUD) が空なら常に拒否する
 * (Access を設定する前にデプロイされても一覧が漏れない)。
 */
import { b64urlToBytes, b64urlToString } from "./b64";
import type { Env } from "./env";

const SKEW_SECONDS = 30;
const JWKS_TTL_MS = 60 * 60 * 1000;

export interface AccessClaims {
  email: string;
  sub: string;
  aud: string[];
  iss: string;
  exp: number;
}

export class AccessVerifyError extends Error {
  constructor(public readonly reason: string) {
    super("cf_access_verify_failed");
  }
}

interface Jwk {
  kid: string;
  kty: string;
  n: string;
  e: string;
}

const jwksCache = new Map<string, { keys: Jwk[]; fetchedAt: number }>();

/** テスト用: JWKS のキャッシュを空にする。 */
export function clearJwksCache(): void {
  jwksCache.clear();
}

function teamIssuer(teamDomain: string): string {
  const trimmed = teamDomain.replace(/\/+$/, "");
  if (trimmed.startsWith("https://")) return trimmed;
  return `https://${trimmed}`;
}

async function fetchJwks(teamDomain: string): Promise<Jwk[]> {
  const issuer = teamIssuer(teamDomain);
  const cached = jwksCache.get(issuer);
  if (cached && Date.now() - cached.fetchedAt < JWKS_TTL_MS) return cached.keys;
  const res = await fetch(`${issuer}/cdn-cgi/access/certs`);
  if (!res.ok) throw new AccessVerifyError("jwks_fetch");
  const body = (await res.json()) as { keys?: Jwk[] };
  const keys = body.keys ?? [];
  jwksCache.set(issuer, { keys, fetchedAt: Date.now() });
  return keys;
}

export async function verifyAccessJwt(
  token: string,
  teamDomain: string,
  expectedAud: string,
): Promise<AccessClaims> {
  const parts = token.split(".");
  if (parts.length !== 3) throw new AccessVerifyError("shape");
  const [headerB64, payloadB64, sigB64] = parts;

  let header: { alg?: string; kid?: string };
  try {
    header = JSON.parse(b64urlToString(headerB64));
  } catch {
    throw new AccessVerifyError("header_parse");
  }
  if (header.alg !== "RS256") throw new AccessVerifyError("alg");
  if (!header.kid) throw new AccessVerifyError("kid");

  const keys = await fetchJwks(teamDomain);
  const jwk = keys.find((k) => k.kid === header.kid);
  if (!jwk) throw new AccessVerifyError("unknown_kid");

  const key = await crypto.subtle.importKey(
    "jwk",
    { kty: jwk.kty, n: jwk.n, e: jwk.e, alg: "RS256", ext: true },
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["verify"],
  );
  let sig: Uint8Array;
  try {
    sig = b64urlToBytes(sigB64);
  } catch {
    throw new AccessVerifyError("signature");
  }
  const ok = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    key,
    sig,
    new TextEncoder().encode(`${headerB64}.${payloadB64}`),
  );
  if (!ok) throw new AccessVerifyError("signature");

  let claims: { email?: unknown; sub?: unknown; aud?: unknown; iss?: unknown; exp?: unknown };
  try {
    claims = JSON.parse(b64urlToString(payloadB64));
  } catch {
    throw new AccessVerifyError("payload_parse");
  }

  const now = Math.floor(Date.now() / 1000);
  if (typeof claims.exp !== "number" || claims.exp + SKEW_SECONDS < now) {
    throw new AccessVerifyError("expired");
  }
  if (claims.iss !== teamIssuer(teamDomain)) throw new AccessVerifyError("issuer");

  const aud = Array.isArray(claims.aud)
    ? claims.aud.filter((a): a is string => typeof a === "string")
    : typeof claims.aud === "string"
      ? [claims.aud]
      : [];
  if (!aud.includes(expectedAud)) throw new AccessVerifyError("audience");
  if (typeof claims.email !== "string" || claims.email.length === 0) {
    throw new AccessVerifyError("email");
  }
  if (typeof claims.sub !== "string" || claims.sub.length === 0) {
    throw new AccessVerifyError("sub");
  }
  return { email: claims.email, sub: claims.sub, aud, iss: claims.iss, exp: claims.exp };
}

/**
 * Access の内側の口の入口。通れば claims、通らなければ null (呼び出し側が 403)。
 * vars が空・ヘッダが無い・検証に失敗、のどれでも null。
 */
export async function requireAccess(req: Request, env: Env): Promise<AccessClaims | null> {
  const team = env.ACCESS_TEAM_DOMAIN?.trim();
  const aud = env.ACCESS_AUD?.trim();
  if (!team || !aud) return null;
  const token = req.headers.get("Cf-Access-Jwt-Assertion");
  if (!token) return null;
  try {
    return await verifyAccessJwt(token, team, aud);
  } catch {
    return null;
  }
}
