import { execFileSync } from "node:child_process";

// The one credential that cannot live in the vault: the agent key that opens
// it. Keychain locally, environment variable in CI or a container.
export function agentKey() {
  if (process.env.ONECLAW_AGENT_API_KEY) return process.env.ONECLAW_AGENT_API_KEY;
  try {
    return execFileSync("/usr/bin/security",
      ["find-generic-password", "-a", process.env.USER ?? "", "-s",
       process.env.CLAWGATE_KEYCHAIN_SERVICE ?? "env-to-vault-demo-1claw", "-w"],
      { encoding: "utf8" }).trim();
  } catch { return null; }
}

export const VAULT_ID = process.env.ONECLAW_VAULT_ID ?? "aee641f6-42e9-4623-b4cb-091d66661f92";
export const BASE_URL = process.env.ONECLAW_BASE_URL ?? "https://api.1claw.co";
