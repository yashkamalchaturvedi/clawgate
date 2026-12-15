// Which paths an agent may take freely, which need a human, which are never
// released to an agent at all.

export const DEFAULT_POLICY = [
  // Deny first: these are never handed to an agent, whatever it says.
  { match: "**/*root*",   tier: "denied", note: "root credentials are never released to an agent" },
  { match: "**/*admin*",  tier: "denied", note: "admin credentials are never released to an agent" },

  // Then the production shapes, which a human has to wave through.
  { match: "prod/**",     tier: "gated",  note: "production path" },
  { match: "**/prod-*",   tier: "gated",  note: "production-prefixed secret" },
  { match: "**/*live*",   tier: "gated",  note: "live key" },

  // Then what an agent may take on its own.
  { match: "dev/**",      tier: "open",   note: "development credential" },
  { match: "test/**",     tier: "open",   note: "test credential" },
  { match: "demo/**",     tier: "open",   note: "demo credential" },

  // Anything unclassified needs a human. Fail closed, not open.
  { match: "**",          tier: "gated",  note: "unclassified path" },
];

// glob -> regex. ** crosses separators, * does not.
function toRegExp(glob) {
  let out = "";
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === "*") {
      if (glob[i + 1] === "*") { out += "[\\s\\S]*"; i++; if (glob[i + 1] === "/") i++; }
      else out += "[^/]*";
    } else if (c === "?") out += "[^/]";
    else out += c.replace(/[.+^${}()|[\]\\]/g, "\\$&");
  }
  return new RegExp(`^${out}$`, "i");
}

export function classify(path, policy = DEFAULT_POLICY) {
  for (const rule of policy) {
    if (toRegExp(rule.match).test(path)) return { ...rule, path };
  }
  return { match: "**", tier: "gated", note: "no rule matched", path };
}
