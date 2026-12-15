#!/usr/bin/env node
// A local view of what the gate has been doing.  npm run dashboard
import { createServer } from "node:http";
import { readFileSync, existsSync } from "node:fs";
import { homedir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const AUDIT = join(homedir(), ".clawgate", "audit.jsonl");
const WEB = join(dirname(fileURLToPath(import.meta.url)), "..", "web");
const PORT = Number(process.env.PORT ?? 7777);

function events() {
  if (!existsSync(AUDIT)) return [];
  return readFileSync(AUDIT, "utf8").split("\n").filter(Boolean)
    .map((l) => { try { return JSON.parse(l); } catch { return null; } })
    .filter(Boolean).reverse().slice(0, 300);
}

createServer((req, res) => {
  if (req.url.startsWith("/api/events")) {
    const all = events();
    const counts = all.reduce((a, e) => (a[e.decision] = (a[e.decision] ?? 0) + 1, a), {});
    res.writeHead(200, { "content-type": "application/json", "cache-control": "no-store" });
    return res.end(JSON.stringify({ events: all, counts, total: all.length }));
  }
  const file = req.url === "/" || req.url === "" ? "index.html" : req.url.split("?")[0].slice(1);
  const path = join(WEB, file);
  if (!path.startsWith(WEB) || !existsSync(path)) { res.writeHead(404); return res.end("not found"); }
  const type = file.endsWith(".css") ? "text/css" : file.endsWith(".js") ? "text/javascript" : "text/html";
  res.writeHead(200, { "content-type": type });
  res.end(readFileSync(path));
}).listen(PORT, () => console.log(`clawgate dashboard -> http://localhost:${PORT}`));
