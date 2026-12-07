import { env } from "cloudflare:test";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { b64ToBytes, bytesToB64 } from "../src/b64";
import type { Env } from "../src/env";
import { signedMessage } from "../src/sign";
import { base32Decode, hotp, matchTotp, STEP_SECONDS } from "../src/totp";
import { accessSetup, call, deny } from "./helpers";

const BASE = "https://tv-inventory.test";
// RFC 6238 の付録 B の秘密 ("12345678901234567890") の base32
const TOTP_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

let signingPem: string;
let verifyKey: CryptoKey;

beforeAll(async () => {
  // テスト用の使い捨て鍵 (本番の鍵ではない)
  const pair = (await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const der = new Uint8Array((await crypto.subtle.exportKey("pkcs8", pair.privateKey)) as ArrayBuffer);
  signingPem = `-----BEGIN PRIVATE KEY-----\n${bytesToB64(der).replace(/.{64}/g, "$&\n")}\n-----END PRIVATE KEY-----\n`;
  verifyKey = pair.publicKey;
});

afterEach(() => vi.unstubAllGlobals());

async function currentCode(offsetSteps = 0): Promise<string> {
  const step = Math.floor(Date.now() / 1000 / STEP_SECONDS) + offsetSteps;
  return hotp(base32Decode(TOTP_SECRET), step);
}

async function setup(): Promise<{ e: Env; jwt: string }> {
  const { env: e, jwt } = await accessSetup("publisher@example.com");
  return { e: { ...e, ADMIN_TOTP_SECRET: TOTP_SECRET, AGENT_SIGNING_KEY: signingPem }, jwt };
}

function publish(jwt: string | null, code: string, body: BodyInit = "Write-Output 'hello'\n", ct = "text/plain; charset=utf-8") {
  const headers: Record<string, string> = { "content-type": ct, "X-TOTP": code };
  if (jwt) headers["Cf-Access-Jwt-Assertion"] = jwt;
  return new Request(`${BASE}/admin/agent`, { method: "POST", headers, body });
}

describe("TOTP", () => {
  it("RFC 6238 の SHA-1 の試験値 (T=59 → 94287082 の下 6 桁)", async () => {
    expect(await hotp(base32Decode(TOTP_SECRET), 1)).toBe("287082");
    expect(await matchTotp(TOTP_SECRET, "287082", 59_000)).toBe(1);
  });
  it("前後 1 刻みまで許し、2 刻み離れたら拒否", async () => {
    const now = 1_000_000_000_000;
    const step = Math.floor(now / 1000 / 30);
    const key = base32Decode(TOTP_SECRET);
    expect(await matchTotp(TOTP_SECRET, await hotp(key, step - 1), now)).toBe(step - 1);
    expect(await matchTotp(TOTP_SECRET, await hotp(key, step + 1), now)).toBe(step + 1);
    expect(await matchTotp(TOTP_SECRET, await hotp(key, step + 2), now)).toBeNull();
  });
});

describe("POST /admin/agent", () => {
  it("Access 無しは 403", async () => {
    const { e } = await setup();
    expect((await call(publish(null, await currentCode()), e)).status).toBe(403);
  });

  it("TOTP の secret が無ければ正しい JWT でも 403", async () => {
    const { e, jwt } = await setup();
    expect((await call(publish(jwt, await currentCode()), { ...e, ADMIN_TOTP_SECRET: undefined })).status).toBe(403);
  });

  it("違う値は 403", async () => {
    const { e, jwt } = await setup();
    const good = await currentCode();
    const wrong = good === "000000" ? "111111" : "000000";
    expect((await call(publish(jwt, wrong), e)).status).toBe(403);
    expect((await call(publish(jwt, "12345"), e)).status).toBe(403);
  });

  it("正しい値で公開でき、同じ値の再利用は 403", async () => {
    const { e, jwt } = await setup();
    const code = await currentCode();
    const r1 = await call(publish(jwt, code), e);
    expect(r1.status).toBe(201);
    expect(((await r1.json()) as { version: number }).version).toBe(1);
    const r2 = await call(publish(jwt, code), e);
    expect(r2.status).toBe(403);
    expect(await r2.json()).toEqual({ error: "code already used" });
    // 前の刻みの値も、もう通らない
    expect((await call(publish(jwt, await currentCode(-1)), e)).status).toBe(403);
  });

  it("64 KB 超は 413", async () => {
    const { e, jwt } = await setup();
    expect((await call(publish(jwt, await currentCode(), "#".repeat(64 * 1024 + 1)), e)).status).toBe(413);
  });

  it("content-type が text/plain でなければ 415、UTF-8 でなければ 400", async () => {
    const { e, jwt } = await setup();
    expect((await call(publish(jwt, await currentCode(), "x", "application/json"), e)).status).toBe(415);
    expect((await call(publish(jwt, await currentCode(), new Uint8Array([0xff, 0xfe, 0x00])), e)).status).toBe(400);
  });

  it("別 origin からは 403、回数制限に掛かれば 429", async () => {
    const { e, jwt } = await setup();
    const req = publish(jwt, await currentCode());
    const cross = new Request(req, { headers: { ...Object.fromEntries(req.headers), Origin: "https://evil.example" } });
    expect((await call(cross, e)).status).toBe(403);
    expect((await call(publish(jwt, await currentCode()), { ...e, ADMIN_LIMIT: deny })).status).toBe(429);
  });

  it("公開で version が増え、sig は公開鍵で検証でき、agent/latest が最新を返す", async () => {
    const { e, jwt } = await setup();
    expect((await call(new Request(`${BASE}/agent/latest`), e)).status).toBe(404);

    expect((await call(publish(jwt, await currentCode(-1), "Write-Output 'v1'\n"), e)).status).toBe(201);
    const script2 = "# 日本語のコメント\nWrite-Output 'v2'\n";
    const r = await call(publish(jwt, await currentCode(0), script2), e);
    expect(r.status).toBe(201);
    expect(((await r.json()) as { version: number }).version).toBe(2);

    const latest = await call(new Request(`${BASE}/agent/latest`), e);
    expect(latest.status).toBe(200);
    const envl = (await latest.json()) as Record<string, unknown>;
    expect(Object.keys(envl).sort()).toEqual(["script", "sig", "version"]);
    expect(envl.version).toBe(2);
    const bytes = b64ToBytes(envl.script as string);
    expect(new TextDecoder().decode(bytes)).toBe(script2);
    const sig = b64ToBytes(envl.sig as string);
    expect(sig.length).toBe(384); // RSA 3072
    expect(await crypto.subtle.verify("RSASSA-PKCS1-v1_5", verifyKey, sig, signedMessage(2, bytes))).toBe(true);
    // version を変えると通らない (古い版の差し戻し防止)
    expect(await crypto.subtle.verify("RSASSA-PKCS1-v1_5", verifyKey, sig, signedMessage(3, bytes))).toBe(false);
    // 1 バイト変えると通らない
    const tampered = bytes.slice();
    tampered[0] ^= 1;
    expect(await crypto.subtle.verify("RSASSA-PKCS1-v1_5", verifyKey, sig, signedMessage(2, tampered))).toBe(false);

    const row = await env.DB.prepare("SELECT published_by FROM agent_releases WHERE version = 2").first<{
      published_by: string;
    }>();
    expect(row!.published_by).toBe("publisher@example.com");
  });

  it("GET /admin は Access の内側で公開フォームを返す", async () => {
    const { e, jwt } = await setup();
    expect((await call(new Request(`${BASE}/admin`), e)).status).toBe(403);
    const res = await call(new Request(`${BASE}/admin`, { headers: { "Cf-Access-Jwt-Assertion": jwt } }), e);
    expect(res.status).toBe(200);
    expect(await res.text()).toContain("publisher@example.com");
  });
});
