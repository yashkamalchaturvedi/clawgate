// Clawgate broker.
//
// An agent never talks to the vault directly. It asks Clawgate, and must say
// why. Clawgate classifies the path, and for anything production-shaped it
// opens a real 1Claw approval and BLOCKS until a human decides. Every outcome
// is written to an audit line, whichever way it goes.

import { createClient } from "@1claw/sdk";
import { classify, DEFAULT_POLICY } from "./policy.js";
import { appendFileSync, mkdirSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

const AUDIT_DIR = join(homedir(), ".clawgate");
const AUDIT_LOG = join(AUDIT_DIR, "audit.jsonl");

export class Clawgate {
  constructor({ apiKey, vaultId, baseUrl = "https://api.1claw.co",
                policy = DEFAULT_POLICY, approvalTimeoutMs = 120_000, onEvent = null } = {}) {
    if (!apiKey) throw new Error("Clawgate needs a 1Claw agent API key");
    if (!vaultId) throw new Error("Clawgate needs a vault id");
    this.vaultId = vaultId;
    this.policy = policy;
    this.approvalTimeoutMs = approvalTimeoutMs;
    this.onEvent = onEvent;
    this.client = createClient({ baseUrl, apiKey });
  }

  log(event) {
    const line = { at: new Date().toISOString(), ...event };
    try { mkdirSync(AUDIT_DIR, { recursive: true }); appendFileSync(AUDIT_LOG, JSON.stringify(line) + "\n"); }
    catch { /* never let auditing break the call path */ }
    if (this.onEvent) { try { this.onEvent(line); } catch {} }
    return line;
  }

  // The agent must state a purpose. "task" or "" is not a purpose -- the whole
  // point of the gate is that a human reads this and can tell what is going on.
  static validateReason(reason) {
    const r = String(reason ?? "").trim();
    if (r.length < 12) return "A reason of at least 12 characters is required; say what the secret is for.";
    if (/^(the\s+)?(task|work|job|it|stuff|things?)\.?$/i.test(r)) return "That reason says nothing. Describe the actual purpose.";
    return null;
  }

  async request({ path, reason, agent = "unknown-agent", timeoutMs = this.approvalTimeoutMs }) {
    const bad = Clawgate.validateReason(reason);
    if (bad) return this.log({ decision: "refused", path, agent, reason, detail: bad });

    const rule = classify(path, this.policy);

    if (rule.tier === "denied")
      return this.log({ decision: "denied", path, agent, reason, tier: rule.tier,
                        detail: rule.note, rule: rule.match });

    if (rule.tier === "gated") {
      const gate = await this.#gate({ path, reason, agent, rule, timeoutMs });
      if (gate.decision !== "approved") return gate;
    }

    try {
      const res = await this.client.secrets.get(this.vaultId, path, { reason: `clawgate(${agent}): ${reason}` });
      const value = res?.data?.value;
      if (!value)
        return this.log({ decision: "vault_refused", path, agent, reason, tier: rule.tier,
                          detail: `1Claw returned HTTP ${res?.meta?.status ?? "n/a"} with no value` });
      this.log({ decision: "released", path, agent, reason, tier: rule.tier, rule: rule.match,
                 value_length: value.length });
      return { decision: "released", path, tier: rule.tier, value };
    } catch (err) {
      return this.log({ decision: "error", path, agent, reason, detail: err.message });
    }
  }

  async #gate({ path, reason, agent, rule, timeoutMs }) {
    let approvalId;
    try {
      const res = await this.client.approvals.request({
        action: "secret.release",
        target_type: "vault",
        target_id: this.vaultId,
        reason,
        declared_risk_tier: 3,
        payload: { secret_path: path, requesting_agent: agent, stated_reason: reason, matched_rule: rule.match },
        summary: {
          title: `Release ${path} to ${agent}?`,
          body: `${agent} is asking for the secret at "${path}". It says: "${reason}". `
              + `This path matched the rule ${rule.match} (${rule.note}), so it cannot be released without you.`,
          fields: [
            { label: "Secret", value: path },
            { label: "Requested by", value: agent },
            { label: "Stated reason", value: reason },
            { label: "Rule", value: `${rule.match} — ${rule.tier}` },
          ],
        },
      });
      approvalId = res?.data?.id ?? res?.id;
      if (!approvalId) throw new Error("1Claw did not return an approval id");
    } catch (err) {
      return this.log({ decision: "error", path, agent, reason, detail: `could not open approval: ${err.message}` });
    }

    this.log({ decision: "awaiting_approval", path, agent, reason, tier: rule.tier, approval_id: approvalId });

    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 2500));
      let status;
      try {
        const s = await this.client.approvals.getStatus(approvalId);
        status = (s?.data ?? s)?.status;
      } catch { continue; }

      if (status === "approved") {
        this.log({ decision: "approved", path, agent, reason, approval_id: approvalId });
        return { decision: "approved", approvalId };
      }
      if (status === "rejected" || status === "denied" || status === "cancelled" || status === "expired")
        return this.log({ decision: "denied_by_human", path, agent, reason, approval_id: approvalId, detail: `human decision: ${status}` });
    }

    try { await this.client.approvals.cancel(approvalId, "clawgate: agent timed out waiting"); } catch {}
    return this.log({ decision: "timed_out", path, agent, reason, approval_id: approvalId,
                      detail: `no human decision within ${Math.round(timeoutMs / 1000)}s; request cancelled` });
  }
}
