// Runs BOTH scanners on the same text and returns both verdicts, so the
// comparison in the README is something you can reproduce rather than take
// on trust. Clawgate's scanner is the same module the MCP server uses.
import { scan } from "../../src/scanner.js";

const BASE = process.env.ONECLAW_BASE_URL || "https://api.1claw.co";
const MAX = 20_000;

async function oneclawInspect(content) {
  const key = process.env.ONECLAW_AGENT_API_KEY;
  if (!key) return { available: false, detail: "not configured" };
  try {
    const t = await fetch(`${BASE}/v1/auth/agent-token`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ api_key: key }),
    });
    if (!t.ok) return { available: false, detail: `token exchange HTTP ${t.status}` };
    const { access_token } = await t.json();
    const r = await fetch(`${BASE}/v1/shroud/inspect-content`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${access_token}` },
      body: JSON.stringify({ content, context: "input" }),
    });
    if (!r.ok) return { available: false, detail: `inspect HTTP ${r.status}` };
    const d = await r.json();
    return { available: true, safe: d.safe, verdict: d.verdict, threat_count: d.threat_count,
             threats: (d.threats ?? []).map((x) => ({ type: x.type, pattern: x.pattern, severity: x.severity })) };
  } catch (e) { return { available: false, detail: e.message }; }
}

export default async (req) => {
  if (req.method !== "POST") return Response.json({ error: "POST only" }, { status: 405 });
  let body = {};
  try { body = await req.json(); } catch { return Response.json({ error: "bad json" }, { status: 400 }); }
  const content = String(body.content ?? "");
  if (!content.trim()) return Response.json({ error: "nothing to scan" }, { status: 400 });
  if (content.length > MAX) return Response.json({ error: `too long (max ${MAX} characters)` }, { status: 413 });

  const [clawgate, oneclaw] = await Promise.all([
    Promise.resolve(scan(content, { filename: body.filename ?? null })),
    oneclawInspect(content),
  ]);
  return Response.json({ clawgate, oneclaw, at: new Date().toISOString() });
};
