import { requireAccess } from "./access";
import { handleLatest, handlePublish } from "./admin";
import type { Env } from "./env";
import { adminPage, html, listPage, type PcRow, type ReleaseRow } from "./pages";
import { handleReport } from "./report";

export type { Env } from "./env";

function plain(status: number, msg: string): Response {
  return new Response(msg, { status, headers: { "content-type": "text/plain; charset=utf-8" } });
}

const forbidden = () => plain(403, "forbidden");

async function listRows(env: Env): Promise<PcRow[]> {
  const { results } = await env.DB.prepare(
    "SELECT name, tv_version, domain_joined, agent_version, first_seen, last_seen, last_ip FROM pcs ORDER BY name",
  ).all<PcRow>();
  return results;
}

export async function route(req: Request, env: Env): Promise<Response> {
  const url = new URL(req.url);
  const path = url.pathname;
  const m = req.method;

  // 認証なしの口 (PC から叩く)
  if (path === "/api/report") {
    return m === "POST" ? handleReport(req, env) : plain(405, "method not allowed");
  }
  if (path === "/agent/latest") {
    return m === "GET" ? handleLatest(env) : plain(405, "method not allowed");
  }

  // ここから下はすべて Access の内側
  const known =
    path === "/" || path === "/api/list" || path.startsWith("/api/pcs/") || path === "/admin" || path === "/admin/agent";
  if (!known) return plain(404, "not found");

  const who = await requireAccess(req, env);
  if (!who) return forbidden();

  if (path === "/" && m === "GET") return html(listPage(await listRows(env), Date.now()));
  if (path === "/api/list" && m === "GET") {
    return new Response(JSON.stringify(await listRows(env)), {
      headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
    });
  }
  if (path.startsWith("/api/pcs/") && m === "DELETE") {
    const name = path.slice("/api/pcs/".length).toUpperCase();
    if (!/^[A-Z0-9][A-Z0-9-]{0,14}$/.test(name)) return plain(400, "invalid name");
    const res = await env.DB.prepare("DELETE FROM pcs WHERE name = ?1").bind(name).run();
    return res.meta.changes === 0 ? plain(404, "not found") : new Response(null, { status: 204 });
  }
  if (path === "/admin" && m === "GET") {
    const { results } = await env.DB.prepare(
      "SELECT version, published_at, published_by FROM agent_releases ORDER BY version DESC LIMIT 50",
    ).all<ReleaseRow>();
    return html(adminPage(results, who.email));
  }
  if (path === "/admin/agent" && m === "POST") return handlePublish(req, env, who);
  return plain(405, "method not allowed");
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    return route(req, env);
  },
} satisfies ExportedHandler<Env>;
