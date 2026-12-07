import { env } from "cloudflare:test";
import { vi } from "vitest";
import { clearJwksCache } from "../src/access";
import type { Env, RateLimit } from "../src/env";
import { route } from "../src/index";

export const TEAM = "unit-team.cloudflareaccess.com";
export const AUD = "unit-aud";
const KID = "unit-kid";

export const allow: RateLimit = { limit: async () => ({ success: true }) };
export const deny: RateLimit = { limit: async () => ({ success: false }) };

/** テスト用の env。回数制限は既定で常に通す (429 は個別に deny を差し込んで確かめる)。 */
export function makeEnv(over: Partial<Env> = {}): Env {
  return {
    DB: env.DB,
    REPORT_LIMIT: allow,
    ADMIN_LIMIT: allow,
    ACCESS_TEAM_DOMAIN: "",
    ACCESS_AUD: "",
    ...over,
  };
}

export function call(req: Request, e: Env = makeEnv()): Promise<Response> {
  return route(req, e);
}

function b64url(bytes: Uint8Array | string): string {
  const bin = typeof bytes === "string" ? bytes : String.fromCharCode(...bytes);
  return btoa(bin).replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
}

let accessKey: CryptoKeyPair | null = null;

/** Access の JWKS を偽の fetch で出し、その鍵で署名した assertion を返す。 */
export async function accessSetup(email = "admin@example.com"): Promise<{ env: Env; jwt: string }> {
  if (!accessKey) {
    accessKey = (await crypto.subtle.generateKey(
      { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
  }
  const pub = (await crypto.subtle.exportKey("jwk", accessKey.publicKey)) as JsonWebKey;
  clearJwksCache();
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => new Response(JSON.stringify({ keys: [{ ...pub, kid: KID, alg: "RS256" }] }))),
  );
  const h = b64url(JSON.stringify({ alg: "RS256", typ: "JWT", kid: KID }));
  const p = b64url(
    JSON.stringify({
      email,
      sub: "sub-1",
      aud: [AUD],
      iss: `https://${TEAM}`,
      exp: Math.floor(Date.now() / 1000) + 600,
    }),
  );
  const sig = new Uint8Array(
    await crypto.subtle.sign("RSASSA-PKCS1-v1_5", accessKey.privateKey, new TextEncoder().encode(`${h}.${p}`)),
  );
  return { env: makeEnv({ ACCESS_TEAM_DOMAIN: TEAM, ACCESS_AUD: AUD }), jwt: `${h}.${p}.${b64url(sig)}` };
}
