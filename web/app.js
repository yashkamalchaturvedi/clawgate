const GROUP = { released:"released", approved:"released",
  denied:"denied", denied_by_human:"denied", vault_refused:"denied", error:"denied",
  awaiting_approval:"gated", timed_out:"gated", refused:"gated" };
const ago = (iso) => { const s = (Date.now() - new Date(iso)) / 1000;
  return s < 60 ? `${Math.round(s)}s ago` : s < 3600 ? `${Math.round(s/60)}m ago` : `${Math.round(s/3600)}h ago`; };

async function tick() {
  let d; try { d = await (await fetch("/api/events", { cache: "no-store" })).json(); } catch { return; }
  const g = { released:0, gated:0, denied:0 };
  for (const [k,n] of Object.entries(d.counts)) g[GROUP[k] ?? "gated"] += n;
  document.getElementById("tiles").innerHTML = [
    ["released","Released"],["gated","Stopped at the gate"],["denied","Denied"]
  ].map(([k,l]) => `<div class="tile ${k}"><div class="n">${g[k]}</div><div class="l">${l}</div></div>`).join("")
   + `<div class="tile"><div class="n">${d.total}</div><div class="l">Total requests</div></div>`;
  document.getElementById("count").textContent = `${d.total} entr${d.total===1?"y":"ies"}`;
  const rows = document.getElementById("rows");
  if (!d.events.length) return;
  rows.innerHTML = d.events.map((e) => `<div class="row">
      <span class="badge b-${e.decision}">${e.decision.replace(/_/g," ")}</span>
      <div><div class="path">${e.path ?? "—"}</div>
        <div class="why">${e.agent ? `<b>${e.agent}</b> — ` : ""}${(e.reason ?? "").replace(/</g,"&lt;")}${e.detail ? ` · ${e.detail.replace(/</g,"&lt;")}` : ""}</div></div>
      <span class="when">${ago(e.at)}</span></div>`).join("");
}
tick(); setInterval(tick, 2000);
