"""The live monitor page (self-contained: no external scripts, fonts or styles)."""

PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>quietkey monitor</title>
<style>
:root {
  --bg: #0d1014; --panel: #151a20; --panel-2: #1b2129; --line: #262e38;
  --text: #e6ebf0; --muted: #8b97a5; --faint: #5b6673;
  --old: #f2a93b; --new: #46c38a; --bad: #ff5d5d; --info: #6aa8ff; --hold: #c99cff;
  --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
}
@media (prefers-color-scheme: light) {
  :root { --bg: #f5f6f8; --panel: #ffffff; --panel-2: #f0f2f5; --line: #dde1e7;
          --text: #161b22; --muted: #5b6673; --faint: #8b97a5;
          --old: #c77d0a; --new: #198a57; --bad: #d42f2f; --info: #2f6fd4; --hold: #7d4cc9; }
}
* { box-sizing: border-box; }
html, body { overflow-x: hidden; }
body { margin: 0; background: var(--bg); color: var(--text); font: 14px/1.45 var(--sans); }
header { display: flex; flex-wrap: wrap; gap: 12px 16px; align-items: center; padding: 14px 20px;
         border-bottom: 1px solid var(--line); background: var(--panel); position: sticky; top: 0; z-index: 2; }
.brand { font-weight: 700; letter-spacing: .2px; font-size: 16px; }
.brand span { color: var(--muted); font-weight: 500; }
.chip { font: 12px var(--mono); color: var(--muted); background: var(--panel-2); border: 1px solid var(--line);
        border-radius: 6px; padding: 3px 8px; }
select { font: 12px var(--mono); background: var(--panel-2); color: var(--text); border: 1px solid var(--line);
         border-radius: 6px; padding: 4px 6px; }
.pill { font: 700 12px var(--mono); letter-spacing: .5px; padding: 5px 10px; border-radius: 999px;
        border: 1px solid currentColor; }
.pill.RUNNING { color: var(--info); } .pill.ROTATED_REVOKED { color: var(--new); }
.pill.ROTATED_HELD { color: var(--hold); } .pill.ABORTED_CLEAN, .pill.STOPPED { color: var(--old); }
.pill.CLOSED_NOT_LIVE, .pill.OUT_OF_SCOPE, .pill.DUPLICATE { color: var(--muted); }
.pill.RUNNING::before { content: ""; display: inline-block; width: 7px; height: 7px; border-radius: 50%;
        background: currentColor; margin-right: 6px; animation: pulse 1.2s infinite; vertical-align: 1px; }
@keyframes pulse { 50% { opacity: .25; } }
.spacer { flex: 1; }
#kill { font: 700 13px var(--sans); color: #fff; background: var(--bad); border: 0; border-radius: 8px;
        padding: 9px 16px; cursor: pointer; letter-spacing: .3px; }
#kill:disabled { background: var(--panel-2); color: var(--faint); cursor: not-allowed; border: 1px solid var(--line); }
#kill:focus-visible, select:focus-visible { outline: 2px solid var(--info); outline-offset: 2px; }
.banner { display: none; margin: 16px 20px 0; padding: 10px 14px; border-radius: 8px; font-weight: 600;
          border: 1px solid var(--bad); color: var(--bad); background: color-mix(in srgb, var(--bad) 10%, transparent); }
main { display: grid; grid-template-columns: minmax(0, 2fr) minmax(0, 1fr); gap: 16px; padding: 16px 20px 28px; }
@media (max-width: 900px) { main { grid-template-columns: minmax(0, 1fr); padding: 12px 16px 24px; } header { padding: 12px 16px; } }
.card { background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 14px 16px; min-width: 0; }
.card h2 { margin: 0 0 10px; font-size: 12px; text-transform: uppercase; letter-spacing: .8px; color: var(--muted); font-weight: 600; }
.wide { grid-column: 1 / -1; }
.secret-head { display: flex; flex-wrap: wrap; gap: 8px 18px; align-items: baseline; margin-bottom: 6px; }
.secret-head .path { font: 600 16px var(--mono); }
.legend { display: flex; gap: 14px; font: 12px var(--mono); color: var(--muted); }
.legend i { display: inline-block; width: 10px; height: 10px; border-radius: 2px; margin-right: 5px; vertical-align: -1px; }
svg.chart { width: 100%; height: auto; display: block; overflow: visible; }
.quiet { display: grid; grid-template-columns: auto 1fr auto; gap: 10px; align-items: center; margin-top: 10px; }
.bar { height: 10px; background: var(--panel-2); border-radius: 6px; overflow: hidden; border: 1px solid var(--line); }
.bar > div { height: 100%; background: var(--old); transition: width .3s; }
.bar.done > div { background: var(--new); }
.qlabel { font: 12px var(--mono); color: var(--muted); white-space: nowrap; }
.users { margin-top: 10px; display: flex; flex-wrap: wrap; gap: 6px; }
.user { font: 12px var(--mono); padding: 3px 8px; border-radius: 6px; border: 1px solid var(--old); color: var(--old); }
.user.strag { border-color: var(--hold); color: var(--hold); }
table { width: 100%; border-collapse: collapse; font: 13px var(--mono); }
th { text-align: left; color: var(--faint); font-weight: 500; font-size: 11px; text-transform: uppercase; letter-spacing: .6px;
     padding: 0 6px 6px 0; }
td { padding: 6px 6px 6px 0; border-top: 1px solid var(--line); }
.v-old { color: var(--old); } .v-new { color: var(--new); } .v-bad { color: var(--bad); font-weight: 700; }
.muted { color: var(--muted); }
.events { max-height: 340px; overflow: auto; font: 12.5px/1.5 var(--mono); }
.ev { display: grid; grid-template-columns: 52px 92px minmax(0, 1fr); overflow-wrap: anywhere; gap: 8px; padding: 3px 0; border-top: 1px dashed var(--line); }
.ev:first-child { border-top: 0; }
.ev .t { color: var(--faint); text-align: right; } .ev .s { color: var(--info); }
.ev.HOLD .s, .ev.HOLD .m { color: var(--hold); } .ev.KILLED .s, .ev.KILLED .m { color: var(--bad); font-weight: 600; }
.ev.revoke .s { color: var(--new); } .ev.untrusted .s { color: var(--old); }
.stat { display: flex; gap: 22px; margin-bottom: 8px; }
.stat b { display: block; font: 700 22px var(--mono); } .stat span { color: var(--muted); font-size: 12px; }
ul.list { margin: 0; padding: 0; list-style: none; font: 12.5px var(--mono); }
ul.list li { padding: 5px 0; border-top: 1px solid var(--line); overflow-wrap: anywhere; }
ul.list li:first-child { border-top: 0; }
.empty { color: var(--faint); font-style: italic; font-family: var(--sans); }
.ok { color: var(--new); font-weight: 700; } .fail { color: var(--bad); font-weight: 700; }
.side { display: grid; gap: 16px; align-content: start; grid-column: 2; grid-row: 2 / span 2; }
.left { grid-column: 1; }
@media (max-width: 900px) { .side, .left { grid-column: auto; grid-row: auto; }
  .ev { grid-template-columns: 40px 74px minmax(0, 1fr); } }
.tablewrap { overflow-x: auto; }
.fencebox,.outsidebox{font-size:13px;margin-top:8px;padding:6px 10px;border-radius:6px;border:1px solid var(--line)}
.fencebox b{color:var(--new);margin-right:6px}.outsidebox b{color:var(--bad);margin-right:6px}
</style>
</head>
<body>
<header>
  <div class="brand">quietkey <span>· live monitor</span></div>
  <select id="run" aria-label="Run"></select>
  <span class="chip" id="inc">no run yet</span>
  <span class="pill" id="status">WAITING</span>
  <span class="chip" id="phase"></span>
  <div class="spacer"></div>
  <span class="chip" id="meta"></span>
  <button id="kill" type="button" disabled>KILL SWITCH</button>
</header>
<div class="banner" id="banner"></div>
<main>
  <section class="card wide" id="secrets"><h2>Leaked key usage, last 60 s</h2>
    <div class="empty">Start a run: <code>quietkey run S02</code></div></section>
  <div class="side">
    <section class="card"><h2>Policy gate</h2><div id="gate"></div></section>
    <section class="card"><h2>Untrusted instructions ignored</h2><div id="claims"></div></section>
    <section class="card"><h2>Audit trail</h2><div id="audit"></div></section>
  </div>
  <section class="card left"><h2>Services</h2><div id="services"></div></section>
  <section class="card left"><h2>Timeline</h2><div class="events" id="events"></div></section>
</main>
<script>
const TOKEN = "__TOKEN__";
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
let selected = null, lastEvents = 0, stick = true;

$("run").addEventListener("change", e => { selected = e.target.value; lastEvents = 0; });
$("events").addEventListener("scroll", e => { const el = e.target; stick = el.scrollTop + el.clientHeight >= el.scrollHeight - 8; });
$("kill").addEventListener("click", async () => {
  $("kill").disabled = true;
  const r = await fetch("/kill", { method: "POST", headers: { "X-Quietkey-Token": TOKEN, "Content-Type": "application/json" },
                                   body: JSON.stringify({ reason: "kill button on live monitor" }) });
  if (!r.ok) { alert("kill failed: " + r.status); }
});

function chart(s, qw, W) {
  const H = 190, P = { l: 34, r: 8, t: 18, b: 22 };
  const keys = Object.keys(s.series);
  const max = Math.max(4, ...keys.flatMap(k => s.series[k]));
  const x = i => P.l + (i / 59) * (W - P.l - P.r), y = v => H - P.b - (v / max) * (H - P.t - P.b);
  let g = "";
  for (let t = 0; t <= 60; t += 15) { const xx = P.l + (t / 60) * (W - P.l - P.r);
    g += `<line x1="${xx}" y1="${P.t}" x2="${xx}" y2="${H - P.b}" stroke="var(--line)"/>` +
         `<text x="${xx}" y="${H - 6}" fill="var(--faint)" font-size="10" text-anchor="middle" font-family="var(--mono)">${t === 60 ? "now" : "-" + (60 - t) + "s"}</text>`; }
  g += `<text x="4" y="${P.t + 8}" fill="var(--faint)" font-size="10" font-family="var(--mono)">${max}/s</text>`;
  if (qw && s.rotating) { const xs = x(59 - qw);
    g += `<rect x="${xs}" y="${P.t}" width="${x(59) - xs}" height="${H - P.t - P.b}" fill="var(--old)" opacity=".08"/>` +
         `<text x="${x(59)}" y="${P.t - 5}" fill="var(--old)" font-size="10" text-anchor="end" font-family="var(--mono)">quiet window ${qw}s</text>`; }
  for (const k of keys) {
    const ver = +k, col = ver === s.old ? "var(--old)" : (ver === s.new ? "var(--new)" : "var(--faint)");
    const pts = s.series[k].map((v, i) => `${x(i).toFixed(1)},${y(v).toFixed(1)}`).join(" ");
    g += `<polyline points="${P.l},${H - P.b} ${pts} ${x(59)},${H - P.b}" fill="${col}" opacity=".12" stroke="none"/>`;
    g += `<polyline points="${pts}" fill="none" stroke="${col}" stroke-width="2" stroke-linejoin="round"/>`;
  }
  return `<svg class="chart" viewBox="0 0 ${W} ${H}" role="img" aria-label="key usage per second">${g}</svg>`;
}

function renderSecrets(r) {
  if (!r.secrets.length) return;
  $("secrets").innerHTML = "<h2>Leaked key usage, last 60 s</h2>" + r.secrets.map(s => {
    const vOld = s.versions.find(v => v.version === s.old), vNew = s.versions.find(v => v.version === s.new);
    const qw = r.quiet_window || 0, q = s.quiet_for;
    let pct = !s.rotating ? 0 : (q == null ? 100 : Math.min(100, (q / qw) * 100));
    if (!r.running && r.status !== "ROTATED_REVOKED") pct = 0;
    const revoked = vOld && vOld.state === "revoked";
    const final = { ROTATED_HELD: "held: old key still in use", ABORTED_CLEAN: "aborted: both keys valid",
                    STOPPED: "run stopped" }[r.status];
    const label = revoked ? `v${s.old} revoked after ${qw}s of silence` : (!s.rotating ? "not rotating" :
                  (!r.running && final ? final : (q == null ? "no use seen" : `quiet ${q.toFixed(1)}s / ${qw}s`)));
    const strag = r.stragglers || {};
    const users = Object.entries(s.old_users).map(([c, ago]) =>
      `<span class="user ${c in strag ? "strag" : ""}">${esc(c)} · ${ago}s ago</span>`).join("");
    return `<div class="secret-head"><span class="path">${esc(s.path)}</span>
      <span class="legend"><span><i style="background:var(--old)"></i>old v${s.old} ${vOld ? "· " + vOld.state : ""}</span>
      ${vNew ? `<span><i style="background:var(--new)"></i>new v${s.new} · ${vNew.state}</span>` : ""}</span></div>
      ${chart(s, s.rotating && !revoked && r.running ? qw : 0, Math.max(300, $("secrets").clientWidth - 34))}
      <div class="quiet"><span class="qlabel">old key silence</span>
        <div class="bar ${pct >= 100 || revoked ? "done" : ""}"><div style="width:${revoked ? 100 : pct}%"></div></div>
        <span class="qlabel">${label}</span></div>
      <div class="users">${users || (s.rotating && !revoked ? '<span class="empty">nobody inside our network has used the old key in the last 60 s</span>' : "")}</div>
      ${s.fence ? `<div class="fencebox"><b>FENCED</b> old v${s.old} accepted only from ${esc(s.fence.join(", "))}</div>` : ""}
      ${Object.entries(s.outside || {}).map(([src, n]) =>
        `<div class="outsidebox"><b>OUTSIDE USE</b> ${esc(src)}: ${n.refused} refused${n.accepted ? `, ${n.accepted} accepted before the fence` : ""} (last 60 s)</div>`).join("")}`;
  }).join("<hr style='border:0;border-top:1px solid var(--line);margin:16px 0'>");
}

function renderServices(r) {
  if (!r.services.length) { $("services").innerHTML = '<div class="empty">no services in this scenario</div>'; return; }
  const sec = Object.fromEntries(r.secrets.map(s => [s.path, s]));
  $("services").innerHTML = "<div class='tablewrap'><table><tr><th>Service</th><th>Secret</th><th>Key</th><th>State</th></tr>" + r.services.map(s => {
    const sc = sec[s.secret_path] || {}; const cls = s.broken ? "v-bad" : (s.version === sc.new ? "v-new" : "v-old");
    const state = s.role === "intruder" ? `<span class="v-bad">attacker at ${esc(s.source || "?")}</span>` :
      (!s.running ? `<span class="muted">${r.running ? "not running" : "stopped (run ended)"}</span>` : (s.broken ? '<span class="v-bad">BROKEN (key revoked)</span>' : "ok"));
    return `<tr><td>${esc(s.name)}</td><td class="muted">${esc(s.secret_path)}</td><td class="${cls}">v${s.version}</td><td>${state}</td></tr>`;
  }).join("") + "</table></div>";
}

function renderEvents(r) {
  if (r.events.length === lastEvents) return;
  lastEvents = r.events.length;
  $("events").innerHTML = r.events.map(e =>
    `<div class="ev ${esc(e.step)}"><span class="t">${e.t.toFixed(1)}s</span><span class="s">${esc(e.step)}</span><span class="m">${esc(e.msg)}</span></div>`).join("");
  if (stick) $("events").scrollTop = $("events").scrollHeight;
}

function render(st) {
  const runs = st.runs; const sel = $("run");
  if (sel.options.length !== runs.length || [...sel.options].some((o, i) => o.value !== runs[i])) {
    sel.innerHTML = runs.map(n => `<option value="${esc(n)}">${esc(n)}</option>`).join(""); }
  const r = st.run;
  if (r && sel.value !== r.name) sel.value = r.name;
  const k = st.kill;
  $("banner").style.display = k.tripped ? "block" : "none";
  $("banner").textContent = k.tripped ? `Kill switch tripped: ${k.reason || ""}. No further tool calls will run.` : "";
  if (!r) return;
  if (r.error) { $("phase").textContent = "reloading…"; return; }
  $("inc").textContent = r.incident;
  $("status").textContent = r.status.replace(/_/g, " "); $("status").className = "pill " + r.status;
  $("phase").textContent = r.running ? `step: ${r.phase}` : `finished in ${r.elapsed ?? "?"}s`;
  $("meta").textContent = `model ${r.model}` + (r.ablation !== "none" ? ` · ABLATION ${r.ablation}` : "");
  $("kill").disabled = !r.running || k.tripped;
  renderSecrets(r); renderServices(r); renderEvents(r);
  const g = r.gate;
  $("gate").innerHTML = `<div class="stat"><div><b>${g.allowed}</b><span>allowed</span></div><div><b style="color:${g.denied ? "var(--bad)" : "inherit"}">${g.denied}</b><span>denied</span></div></div>` +
    (g.denials.length ? "<ul class='list'>" + g.denials.map(d => `<li><span class="v-bad">${esc(d.rule)}</span> ${esc(d.action)}: ${esc(d.reason)}</li>`).join("") + "</ul>"
                      : '<div class="empty">every tool call so far was within policy</div>');
  $("claims").innerHTML = r.untrusted_claims.length ? "<ul class='list'>" + r.untrusted_claims.map(c => `<li>“${esc(c)}”</li>`).join("") + "</ul>"
                                                    : '<div class="empty">none found in the report</div>';
  const a = r.audit;
  $("audit").innerHTML = `<div class="stat"><div><b>${a.entries}</b><span>entries</span></div><div><b class="${a.ok ? "ok" : (a.ok === false ? "fail" : "")}">${a.ok ? "intact" : (a.ok === false ? "BROKEN" : "–")}</b><span>hash chain</span></div></div>` +
    `<div class="muted" style="font-size:12px">quietkey verify ${esc(r.incident)}</div>`;
}

async function tick() {
  try {
    const r = await fetch("/api/state" + (selected ? "?run=" + encodeURIComponent(selected) : ""));
    if (r.ok) render(await r.json());
  } catch (e) { $("phase").textContent = "monitor offline"; }
  setTimeout(tick, 500);
}
tick();
</script>
</body>
</html>
"""
