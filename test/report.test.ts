import { env } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { call, deny, makeEnv } from "./helpers";

const URL_ = "https://tv-inventory.test/api/report";

function report(body: unknown, headers: Record<string, string> = {}): Request {
  return new Request(URL_, {
    method: "POST",
    headers: { "content-type": "application/json", "CF-Connecting-IP": "192.0.2.1", ...headers },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}

const ok = { name: "pc-01", tv_version: "15.48.4", domain_joined: true, agent_version: 1 };

describe("POST /api/report", () => {
  it("正常は 204 で、名前は大文字で保存される", async () => {
    const res = await call(report(ok));
    expect(res.status).toBe(204);
    const row = await env.DB.prepare("SELECT * FROM pcs").first<Record<string, unknown>>();
    expect(row).toMatchObject({
      name: "PC-01",
      tv_version: "15.48.4",
      domain_joined: 1,
      agent_version: 1,
      last_ip: "192.0.2.1",
    });
  });

  it("tv_version は null を受け付ける", async () => {
    expect((await call(report({ ...ok, tv_version: null }))).status).toBe(204);
  });

  it.each([
    ["name 空", { ...ok, name: "" }],
    ["name 16 文字", { ...ok, name: "A".repeat(16) }],
    ["name 先頭がハイフン", { ...ok, name: "-PC" }],
    ["name 数字だけ", { ...ok, name: "12345" }],
    ["name 記号", { ...ok, name: "PC_01" }],
    ["name 非文字列", { ...ok, name: 1 }],
    ["tv_version 1 区切りのみ", { ...ok, tv_version: "15" }],
    ["tv_version 5 区切り", { ...ok, tv_version: "1.2.3.4.5" }],
    ["tv_version 文字", { ...ok, tv_version: "15.x" }],
    ["tv_version 数値", { ...ok, tv_version: 15.4 }],
    ["domain_joined 文字列", { ...ok, domain_joined: "true" }],
    ["domain_joined null", { ...ok, domain_joined: null }],
    ["agent_version 0", { ...ok, agent_version: 0 }],
    ["agent_version 小数", { ...ok, agent_version: 1.5 }],
    ["agent_version 上限超え", { ...ok, agent_version: 1_000_001 }],
    ["agent_version 文字列", { ...ok, agent_version: "1" }],
    ["余分なキー", { ...ok, extra: 1 }],
    ["キー不足", { name: "PC", tv_version: null, domain_joined: true }],
    ["配列", [ok]],
    ["壊れた JSON", "{"],
  ])("%s は 400", async (_label, body) => {
    const res = await call(report(body));
    expect(res.status).toBe(400);
    const text = await res.text();
    expect(text.length).toBeLessThan(100);
    expect(text).not.toContain("PC_01");
  });

  it("content-type が JSON でなければ 415", async () => {
    expect((await call(report(ok, { "content-type": "text/plain" }))).status).toBe(415);
  });

  it("1 KB を超える本文は 413 (Content-Length)", async () => {
    const big = JSON.stringify({ ...ok, pad: "x".repeat(1100) });
    expect((await call(report(big))).status).toBe(413);
  });

  it("1 KB を超える本文は 413 (長さ不明の stream でも読んだ量で切る)", async () => {
    const chunk = new TextEncoder().encode("x".repeat(600));
    const stream = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(chunk);
        c.enqueue(chunk);
        c.close();
      },
    });
    const req = new Request(URL_, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: stream,
      // @ts-expect-error workerd の Request は duplex を要求しないが型には在る
      duplex: "half",
    });
    expect(req.headers.get("content-length")).toBeNull();
    expect((await call(req)).status).toBe(413);
  });

  it("回数制限に掛かれば 429", async () => {
    expect((await call(report(ok), makeEnv({ REPORT_LIMIT: deny }))).status).toBe(429);
  });

  it("GET は 405", async () => {
    expect((await call(new Request(URL_))).status).toBe(405);
  });

  it("upsert で first_seen は変わらず、last_seen と版は更新される", async () => {
    await call(report(ok));
    const first = await env.DB.prepare("SELECT first_seen, last_seen FROM pcs").first<{
      first_seen: string;
      last_seen: string;
    }>();
    await new Promise((r) => setTimeout(r, 5));
    await call(report({ ...ok, name: "PC-01", tv_version: "15.50.1", agent_version: 2 }));
    const second = await env.DB.prepare("SELECT * FROM pcs").all<Record<string, unknown>>();
    expect(second.results).toHaveLength(1);
    expect(second.results[0].first_seen).toBe(first!.first_seen);
    expect(second.results[0].last_seen).not.toBe(first!.last_seen);
    expect(second.results[0].tv_version).toBe("15.50.1");
    expect(second.results[0].agent_version).toBe(2);
  });

  it("200 行に達したら新しい名前は 409、既存の名前は更新できる", async () => {
    const stmts = [];
    for (let i = 0; i < 200; i++) {
      stmts.push(
        env.DB.prepare(
          "INSERT INTO pcs (name, tv_version, domain_joined, agent_version, first_seen, last_seen) VALUES (?1, NULL, 0, 1, 'x', 'x')",
        ).bind(`PC-${i}`),
      );
    }
    await env.DB.batch(stmts);
    expect((await call(report({ ...ok, name: "NEW-PC" }))).status).toBe(409);
    expect((await call(report({ ...ok, name: "pc-5" }))).status).toBe(204);
    const n = await env.DB.prepare("SELECT COUNT(*) AS n FROM pcs").first<{ n: number }>();
    expect(n!.n).toBe(200);
  });
});
