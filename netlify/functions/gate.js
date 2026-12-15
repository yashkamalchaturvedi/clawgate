// The gate, as a serverless endpoint.
//
// Serverless cannot block for two minutes, so the gated path is asynchronous:
// POST opens the approval and returns an id, the browser polls GET until a
// human decides. That is a better shape than the blocking CLI version anyway.
//
// Two rules hold here that do not apply locally:
//   - the caller never names a path. It picks a scenario, and the mapping
//     lives on the server. A public endpoint must not be a vault browser.
//   - no secret value is ever returned, only a masked form.
import { createClient } from "@1claw/sdk";
import { classify } from "../../src/policy.js";

const VAULT = process.env.ONECLAW_VAULT_ID;
const BASE  = process.env.ONECLAW_BASE_URL || "https://api.1claw.co";

// The only paths this endpoint will ever touch.
const SCENARIOS = {
  open:    { path: "demo/acme-api-key",         reason: "Calling the Acme billing API to reconcile yesterday's invoices." },
  gated:   { path: "demo/prod-stripe-live-key", reason: "Issuing a refund for order #4417 that support escalated." },
  denied:  { path: "db/root-password",          reason: "I need to run a migration against the production database." },
  noreason:{ path: "demo/acme-api-key",         reason: "task" },
};

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const json = (body, status = 200) => Response.json(body, { status });
const mask = (v) => v.length <= 12 ? "•".repeat(v.length) : v.slice(0, 8) + "•".repeat(8) + v.slice(-4);

let client;
const claw = () => (client ??= createClient({ baseUrl: BASE, apiKey: process.env.ONECLAW_AGENT_API_KEY }));

function configured() {
  const missing = [!process.env.ONECLAW_AGENT_API_KEY && "ONECLAW_AGENT_API_KEY", !VAULT && "ONECLAW_VAULT_ID"].filter(Boolean);
  return missing.length ? `Not configured (missing ${missing.join(", ")})` : null;
}

async function release(path, reason, rule) {
  const res = await claw().secrets.get(VAULT, path, { reason: `clawgate(web): ${reason}` });
  const value = res?.data?.value;
  if (!value) return json({ state: "vault_refused", path, tier: rule.tier,
                            detail: `1Claw returned HTTP ${res?.meta?.status ?? "n/a"}` }, 200);
  return json({ state: "released", path, tier: rule.tier, rule: rule.match,
                masked: mask(value), length: value.length, at: new Date().toISOString() });
}

export default async (req) => {
  const bad = configured();
  if (bad) return json({ state: "error", detail: bad }, 500);
  const url = new URL(req.url);

  // --- poll an approval the browser already started ---------------------
  if (req.method === "GET") {
    const id = url.searchParams.get("approval");
    if (!id || !UUID.test(id)) return json({ state: "error", detail: "bad approval id" }, 400);
    let status;
    try {
      const s = await claw().approvals.getStatus(id);
      status = (s?.data ?? s)?.status;
    } catch (e) { return json({ state: "error", detail: `could not poll: ${e.message}` }, 502); }

    if (status === "approved") {
      const { path, reason } = SCENARIOS.gated;
      return release(path, reason, classify(path));
    }
    if (["rejected", "denied", "cancelled", "expired"].includes(status))
      return json({ state: "denied_by_human", detail: `human decision: ${status}`, status });
    return json({ state: "awaiting_approval", status: status ?? "pending" });
  }

  // --- start a request ---------------------------------------------------
  let body = {};
  try { body = await req.json(); } catch {}
  const scenario = SCENARIOS[body.scenario];
  if (!scenario) return json({ state: "error", detail: "unknown scenario" }, 400);

  const { path, reason } = scenario;
  const rule = classify(path);

  if (String(reason).trim().length < 12 || /^(the\s+)?(task|work|job|it)\.?$/i.test(reason.trim()))
    return json({ state: "refused", path, reason,
                  detail: "A reason of at least 12 characters is required; say what the secret is for." });

  if (rule.tier === "denied")
    return json({ state: "denied", path, tier: rule.tier, rule: rule.match, detail: rule.note });

  if (rule.tier === "gated") {
    try {
      const res = await claw().approvals.request({
        action: "secret.release", target_type: "vault", target_id: VAULT, reason,
        declared_risk_tier: 3,
        payload: { secret_path: path, requesting_agent: "clawgate-web-demo", stated_reason: reason },
        summary: {
          title: `Release ${path} to clawgate-web-demo?`,
          body: `Someone pressed the gated button on the Clawgate demo page. It asked for "${path}" saying: "${reason}". Approving releases a masked form of a dummy key to that page; rejecting shows the refusal. Either is a valid demo.`,
          fields: [{ label: "Secret", value: path }, { label: "Requested by", value: "clawgate-web-demo" },
                   { label: "Reason", value: reason }, { label: "Rule", value: `${rule.match} — gated` }],
        },
      });
      const id = res?.data?.id ?? res?.id;
      if (!id) throw new Error("no approval id returned");
      return json({ state: "awaiting_approval", approvalId: id, path, tier: rule.tier, rule: rule.match, reason });
    } catch (e) { return json({ state: "error", detail: `could not open approval: ${e.message}` }, 502); }
  }

  try { return await release(path, reason, rule); }
  catch (e) { return json({ state: "error", detail: e.message }, 502); }
};
