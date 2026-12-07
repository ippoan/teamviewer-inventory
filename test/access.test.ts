import { env } from "cloudflare:test";
import { afterEach, describe, expect, it, vi } from "vitest";
import { accessSetup, call, makeEnv } from "./helpers";

afterEach(() => vi.unstubAllGlobals());

const BASE = "https://tv-inventory.test";

describe("Access の内側の口", () => {
  it.each(["/", "/api/list", "/admin"])("%s は Access のヘッダ無しで 403", async (p) => {
    const { env: e } = await accessSetup();
    expect((await call(new Request(BASE + p), e)).status).toBe(403);
  });

  it("vars が空なら正しい JWT でも 403", async () => {
    const { jwt } = await accessSetup();
    const res = await call(new Request(`${BASE}/api/list`, { headers: { "Cf-Access-Jwt-Assertion": jwt } }), makeEnv());
    expect(res.status).toBe(403);
  });

  it("aud が違えば 403", async () => {
    const { env: e, jwt } = await accessSetup();
    const res = await call(
      new Request(`${BASE}/api/list`, { headers: { "Cf-Access-Jwt-Assertion": jwt } }),
      { ...e, ACCESS_AUD: "other" },
    );
    expect(res.status).toBe(403);
  });

  it("署名を書き換えた JWT は 403", async () => {
    const { env: e, jwt } = await accessSetup();
    const bad = jwt.slice(0, -4) + (jwt.endsWith("AAAA") ? "BBBB" : "AAAA");
    const res = await call(new Request(`${BASE}/api/list`, { headers: { "Cf-Access-Jwt-Assertion": bad } }), e);
    expect(res.status).toBe(403);
  });

  it("正しい JWT なら一覧を名前順で返す", async () => {
    await env.DB.batch(
      ["PC-B", "PC-A"].map((n) =>
        env.DB.prepare(
          "INSERT INTO pcs (name, tv_version, domain_joined, agent_version, first_seen, last_seen) VALUES (?1, '15.1', 1, 1, 'x', 'x')",
        ).bind(n),
      ),
    );
    const { env: e, jwt } = await accessSetup();
    const res = await call(new Request(`${BASE}/api/list`, { headers: { "Cf-Access-Jwt-Assertion": jwt } }), e);
    expect(res.status).toBe(200);
    const rows = (await res.json()) as { name: string }[];
    expect(rows.map((r) => r.name)).toEqual(["PC-A", "PC-B"]);
  });

  it("GET / は HTML で、古い版に色、7 日より前の行は薄く", async () => {
    const old = new Date(Date.now() - 8 * 86400_000).toISOString();
    const now = new Date().toISOString();
    await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO pcs (name, tv_version, domain_joined, agent_version, first_seen, last_seen) VALUES ('NEW', '15.50.1', 1, 1, ?1, ?1)",
      ).bind(now),
      env.DB.prepare(
        "INSERT INTO pcs (name, tv_version, domain_joined, agent_version, first_seen, last_seen) VALUES ('OLD', '15.9.0', 0, 1, ?1, ?1)",
      ).bind(old),
    ]);
    const { env: e, jwt } = await accessSetup();
    const res = await call(new Request(`${BASE}/`, { headers: { "Cf-Access-Jwt-Assertion": jwt } }), e);
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toContain("text/html");
    const body = await res.text();
    expect(body).toContain('<tr class="old stale">');
    expect(body).toMatch(/<tr class="">\s*<td>NEW<\/td>/);
  });

  it("DELETE /api/pcs/:name は Access 必須で行を消す", async () => {
    await env.DB.prepare(
      "INSERT INTO pcs (name, tv_version, domain_joined, agent_version, first_seen, last_seen) VALUES ('FAKE-1', NULL, 0, 1, 'x', 'x')",
    ).run();
    const { env: e, jwt } = await accessSetup();
    expect((await call(new Request(`${BASE}/api/pcs/fake-1`, { method: "DELETE" }), e)).status).toBe(403);
    const res = await call(
      new Request(`${BASE}/api/pcs/fake-1`, { method: "DELETE", headers: { "Cf-Access-Jwt-Assertion": jwt } }),
      e,
    );
    expect(res.status).toBe(204);
    const n = await env.DB.prepare("SELECT COUNT(*) AS n FROM pcs").first<{ n: number }>();
    expect(n!.n).toBe(0);
  });

  it("知らない path は 404", async () => {
    expect((await call(new Request(`${BASE}/nope`))).status).toBe(404);
  });
});
