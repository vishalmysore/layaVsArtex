import { SCENARIOS, SCENARIO, ATTACKER, BENIGN, DETECTOR } from "./scenarios.js";
import { DOMAINS, DOMAIN, ALL_SCENARIOS, ANY_SCENARIO, domainOf } from "./domains.js";
import { Replay, baseline, GOAL, RUN_DEFAULTS } from "./engine.js";
import { ACTIONS, DECISION_SCHEMA, validateDecision } from "./catalog.js";
import { gatherEvidence } from "./evidence.js";
import { CODE_TEXT } from "./evidence.js";
import * as MD from "./models.js";

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmtT = (m) => { if (m == null) return "–"; const s = Math.round(m * 60); const h = Math.floor(s / 3600), mm = Math.floor((s % 3600) / 60), ss = s % 60; return `T+${h}:${String(mm).padStart(2, "0")}:${String(ss).padStart(2, "0")}`; };
const fmtM = (m) => (m == null ? "–" : m < 1 ? `${Math.round(m * 60)} s` : `${Math.floor(m / 60) ? Math.floor(m / 60) + " h " : ""}${Math.round(m % 60)} min`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const BLOCK_TEXT = { 53003: "blocked by Conditional Access (53003)", 50057: "account disabled (50057)", 50076: "MFA required, not completed (50076)", 7000112: "application disabled (7000112)", 7000215: "invalid client secret (7000215)", session: "session revoked" };
const STEP_LABEL = { spray: "Spray", signin: "Foothold", graph_burst: "Graph recon", github: "Secret hunt", sp_fail: "Secret tries", sp_signin: "App sign-in", kv_read: "Vault read", cred_add: "Own credential", role_assign: "Global Admin", api_scrape: "Claims scrape", data_export: "Bulk export", probe: "Probe", session_reuse: "Session hijack", config_change: "Admin change" };
// per-scenario wording for the attacker's goal (the cloud scenarios keep the original "Global Admin" text)
const goalOf = (scn) => scn.goalLabel || "Global Admin";
const preventedOf = (scn) => scn.preventedText || "Privileged access prevented";
const goalPhraseOf = (scn) => scn.goalPhrase || "privileged access";

const S = { domain: DOMAINS[0], scn: SCENARIOS[0], replay: null, running: false, stop: false, cy: null, base: {}, selected: null };
window.__lva = { S, MD };

// ------------------------------------------------------------------ settings
function settings() {
  const a = $("analyst").value;
  return { ...RUN_DEFAULTS, tau: Number($("tau").value) > 1 ? 1.01 : Number($("tau").value) /* last slider stop = never */, analystDelay: a === "none" ? null : Number(a), useS2: $("useS2").checked, logSeed: Math.max(1, Math.floor(Number($("logSeed").value)) || 1) };
}

// ------------------------------------------------------------------ models
function setStatus(t, err = false) { $("status").textContent = t; $("status").classList.toggle("err", err); }
function setProgress(f) { $("progress").hidden = f == null; $("progressBar").style.width = `${Math.round((f || 0) * 100)}%`; }
function updatePill() {
  const n = Object.keys(MD.M.recorded.laya).length;
  const parts = [];
  parts.push(MD.M.laya ? `Laya live (${MD.M.info.variant}, ${MD.M.info.backend})` : `Laya: recorded (${n} answers)`);
  if (MD.M.s2) parts.push("System 2 live");
  $("modelPillText").textContent = parts.join(" · ");
  $("modelPill").classList.toggle("live", !!MD.M.laya);
}
MD.onChange(updatePill);

async function initModels() {
  for (const [id, label] of Object.entries(MD.S2_MODELS)) $("s2Model").add(new Option(label, id));
  try {
    const man = await MD.manifest();
    $("variant").innerHTML = "";
    for (const [k, v] of Object.entries(man.variants)) $("variant").add(new Option(`${k}: ${v.label}`, k));
    $("variant").value = man.variants.q4e8 ? "q4e8" : Object.keys(man.variants)[0];
    $("loadBtn").disabled = false;
  } catch (e) { setStatus("Could not read the model manifest from Hugging Face: " + e.message, true); }
  $("loadBtn").onclick = loadS1;
  $("s2LoadBtn").onclick = loadS2;
}

async function loadS1() {
  $("loadBtn").disabled = true;
  try {
    const info = await MD.startLaya({ variant: $("variant").value, backend: $("backend").value, onStatus: setStatus, onProgress: setProgress });
    setStatus(`System 1 ready: ${info.model} (${info.variant}, ${info.backend}${info.backend === "wasm" ? `, ${info.threads} thread${info.threads > 1 ? "s" : ""}` : ""}). Download ${(info.downloadMs / 1000).toFixed(1)} s, session ${(info.initMs / 1000).toFixed(1)} s. Replays now run live.`);
    $("loadBtn").textContent = "Loaded";
  } catch (e) { console.error(e); setStatus("Could not load System 1: " + (e?.message || e), true); $("loadBtn").disabled = false; }
  finally { setProgress(null); }
}

async function loadS2() {
  $("s2LoadBtn").disabled = true;
  try {
    await MD.startS2({ model: $("s2Model").value, onProgress: (f, t) => { setProgress(f); setStatus("System 2: " + t); } });
    setStatus(`System 2 ready: ${$("s2Model").value} (WebGPU).`);
    $("s2LoadBtn").textContent = "Loaded";
  } catch (e) { console.error(e); setStatus("Could not load System 2: " + (e?.message || e), true); $("s2LoadBtn").disabled = false; }
  finally { setProgress(null); }
}

// ------------------------------------------------------------------ graph
const COLX = { ip: 90, user: 360, sp: 360, org: 640, repo: 640, vault: 640, role: 640, store: 640, ext: 640 };
function nodeLabel(n) {
  const dir = S.scn.directory;
  let l = n.label;
  if (n.kind === "ip") { const d = dir.ips[n.label]; l = `${n.label}\n${d ? d.label.replace(/^(the|a|an) /, "") : "unknown network"}`; }
  if (n.lastAction && n.lastAction !== "NO_ACTION") l += `\n${n.lastAction}`;
  else if (n.status === "flagged") l += "\nheld for analyst";
  return l;
}
function initCy() {
  S.cy?.destroy();
  S.cy = cytoscape({
    container: $("cy"), wheelSensitivity: 0.2, minZoom: 0.3, maxZoom: 2,
    style: [
      { selector: "node", style: { label: "data(label)", "text-wrap": "wrap", "font-size": 10.5, color: "#dbe4f0", "text-valign": "bottom", "text-margin-y": 5, width: 30, height: 30, "background-color": "#475569", "border-width": 2, "border-color": "#1e293b", "text-outline-width": 2, "text-outline-color": "#0e1623" } },
      { selector: "node[kind='ip']", style: { shape: "round-rectangle", "background-color": "#64748b", width: 34, height: 24 } },
      { selector: "node[kind='user']", style: { shape: "ellipse", "background-color": "#3b82f6" } },
      { selector: "node[kind='sp']", style: { shape: "hexagon", "background-color": "#a855f7", width: 34, height: 32 } },
      { selector: "node[kind='vault'], node[kind='repo'], node[kind='org'], node[kind='role']", style: { shape: "barrel", "background-color": "#14b8a6", width: 28, height: 26 } },
      { selector: "node[kind='role']", style: { shape: "star", "background-color": "#eab308" } },
      { selector: "node[kind='org']", style: { shape: "round-rectangle", width: 40, height: 28 } },
      { selector: "node[kind='store']", style: { shape: "barrel", "background-color": "#14b8a6", width: 30, height: 28 } },
      { selector: "node[kind='asset']", style: { shape: "round-rectangle", "background-color": "#f59e0b", width: 44, height: 30 } },
      { selector: "node[kind='ext']", style: { shape: "diamond", "background-color": "#f87171", width: 30, height: 30 } },
      { selector: "node.monitor", style: { "border-color": "#fbbf24", "border-width": 3 } },
      { selector: "node.flagged", style: { "border-color": "#fb923c", "border-width": 3, "border-style": "dashed" } },
      { selector: "node.contained", style: { "border-color": "#36d399", "border-width": 5, color: "#bbf7d0" } },
      { selector: "node.pulse", style: { "overlay-color": "#60a5fa", "overlay-opacity": 0.25, "overlay-padding": 8 } },
      { selector: "edge", style: { width: 1.6, "line-color": "#64748b", "target-arrow-color": "#64748b", "target-arrow-shape": "triangle", "curve-style": "bezier", label: "data(label)", "font-size": 9, color: "#94a3b8", "text-rotation": "autorotate", "text-background-color": "#0e1623", "text-background-opacity": 0.85, "text-background-padding": 2 } },
      { selector: "edge.atk", style: { "line-color": "#f87171", "target-arrow-color": "#f87171" } },
      { selector: "edge.blocked", style: { "line-style": "dashed", "line-color": "#36d399", "target-arrow-color": "#36d399", color: "#86efac" } },
    ],
    layout: { name: "preset" },
  });
  S.col = { ip: 0, mid: 0, res: 0 };
  S.cy.on("tap", "node", (e) => {
    const id = e.target.id();
    const r = [...(S.replay?.results || [])].reverse().find((x) => x.decision.target === id);
    if (r) selectResult(r);
  });
}
function syncGraph() {
  const g = S.replay.g, cy = S.cy;
  let added = false;
  for (const n of g.nodes.values()) {
    if (n.kind === "dec") continue;
    let el = cy.$id(n.id);
    if (!el.length) {
      const col = n.kind === "ip" ? "ip" : n.kind === "user" || n.kind === "sp" ? "mid" : "res";
      const y = 40 + S.col[col]++ * 78;
      el = cy.add({ data: { id: n.id, kind: n.kind, label: "" }, position: { x: COLX[n.kind] ?? 640, y } });
      added = true;
    }
    el.data("label", nodeLabel(n));
    el.removeClass("monitor flagged contained").addClass(n.status === "normal" ? "" : n.status);
  }
  for (const e of g.edges.values()) {
    if (e.decision) continue;
    let el = cy.$id(e.id);
    const atk = e.events.some((id) => g.events.get(id)?.actor === ATTACKER && !g.events.get(id)?.blocked);
    const label = e.ok === 0 && e.blocked ? `${e.rel}${e.blocked > 1 ? ` ×${e.blocked}` : ""}` : e.rel;
    if (!el.length) { el = cy.add({ data: { id: e.id, source: e.source, target: e.target, label } }); added = true; }
    el.data("label", label);
    el.toggleClass("blocked", e.ok === 0 && e.blocked > 0);
    el.toggleClass("atk", !!atk);
  }
  if (added) cy.fit(undefined, 30);
}
function pulse(id) { const el = S.cy.$id(id); el.addClass("pulse"); setTimeout(() => el.removeClass("pulse"), 700); }

// ------------------------------------------------------------------ panels
function logRow(ev) {
  const src = { spray: "Entra sign-in logs", signin: "Entra sign-in logs", graph_burst: "Graph activity logs", github: "GitHub audit log", secret_alert: "GitHub secret scanning", sp_fail: "Entra SP sign-ins", sp_signin: "Entra SP sign-ins", kv_read: "Key Vault diagnostics", cred_add: "Entra audit log", role_assign: "Entra audit log", api_scrape: "Claims API gateway logs", data_export: ev.dest ? "Egress proxy logs" : "Data store audit logs", probe: ev.asset === "vpn-gateway" ? "Gateway access logs" : "Web server / WAF logs", session_reuse: "Gateway session logs", config_change: "Admin audit log" }[ev.type];
  const piped = S.scn?.pipeline && { probe: ev.dbErrors !== undefined ? "Web / WAF ⨝ database (joined)" : "Web / WAF log (parsed)", signin: "Portal app log (parsed)", config_change: "Portal app log (parsed)" }[ev.type];
  const fmt = (n) => Number(n).toLocaleString("en-US");
  const txt = {
    spray: () => `${fmt(ev.fails)} failed sign-ins from ${ev.ip} against ${fmt(ev.accounts)} accounts in ${ev.window} min (peak ${fmt(ev.peak)}/min)`,
    signin: () => `${ev.user} sign-in from ${ev.ip}${ev.priorFails ? ` after ${ev.priorFails} failures` : ""}, MFA ${ev.mfa}`,
    graph_burst: () => `${ev.principal} made ${ev.requests} Graph requests to ${ev.endpoints} endpoints from ${ev.ip}`,
    github: () => `${ev.user} searched "${ev.query}" in ${ev.searches} repos, cloned ${ev.cloned}`,
    secret_alert: () => `client secret of ${ev.app} found in ${ev.visibility} repo ${ev.repo}`,
    sp_fail: () => `${ev.sp}: ${ev.count}× error ${ev.code} (${CODE_TEXT[ev.code]}) from ${ev.ip}`,
    sp_signin: () => `${ev.sp} sign-in from ${ev.ip}`,
    kv_read: () => `${ev.principal} read ${ev.secrets} secrets from ${ev.vault}`,
    cred_add: () => `${ev.by} added a client secret to ${ev.app}${ev.ticket ? ` (ticket ${ev.ticket})` : ""}`,
    role_assign: () => `${ev.by} → ${ev.target}: ${ev.role}${ev.pim ? " via PIM" : ""}${ev.ticket ? ` (ticket ${ev.ticket})` : ""}`,
    api_scrape: () => `${ev.principal} made ${fmt(ev.requests)} claims-API requests from ${ev.ip}${ev.sequential ? " walking claim IDs" : ""}: ${fmt(ev.notFound)} not found${ev.foreign ? `, ${fmt(ev.foreign)} other customers' records returned` : ""}${ev.ticket ? ` (release ${ev.ticket})` : ""}`,
    probe: () => `${ev.ip} sent ${fmt(ev.requests)} requests to ${ev.asset}${ev.paths > 3 ? ` (${fmt(ev.paths)} paths, ${fmt(ev.notFound || 0)} not found)` : ""}${ev.exploit ? `: ${fmt(ev.exploit)} match the ${ev.exploitName} exploit pattern${ev.leaked ? ", replies leak memory" : ""}` : ""}${ev.sqli ? `: ${fmt(ev.sqli)} SQL-injection payloads, ${fmt(ev.dbErrors)} database errors${ev.dumped ? `, ${fmt(ev.dumped)} rows returned` : ""}` : ""}${ev.ticket ? ` (ticket ${ev.ticket})` : ""}`,
    session_reuse: () => `gateway session of ${ev.user} used from ${ev.ip}, no sign-in`,
    config_change: () => `${ev.by} from ${ev.ip}: ${ev.change}${ev.ticket ? ` (ticket ${ev.ticket})` : ""}`,
    data_export: () => (ev.dest ? `${ev.principal} sent ${fmt(ev.mb)} MB from ${ev.store} to ${ev.dest}` : `${ev.principal} exported ${fmt(ev.records)} ${ev.unit || "records"} from ${ev.store}${ev.ticket ? ` (ticket ${ev.ticket})` : ""}`),
  }[ev.type]();
  const res = ev.blocked ? BLOCK_TEXT[ev.blockCode] || "blocked" : ev.type === "sp_fail" ? "failed" : "succeeded";
  const truth = ev.actor === ATTACKER ? (ev.blocked ? "res-blocked" : "res-ok") : "res-benign";
  const tr = document.createElement("tr");
  if (ev.blocked) tr.className = "blocked";
  tr.innerHTML = `<td>${fmtT(ev.t)}</td><td>${esc(piped || src)}</td><td><span class="refs">${ev.id}</span> ${esc(txt)}</td><td class="${truth}">${esc(res)}</td>`;
  $("logTable").tBodies[0].prepend(tr);
}

function plannerSync() {
  const ol = $("plannerLog");
  const items = S.replay.log;
  for (let i = ol.children.length; i < items.length; i++) {
    const li = document.createElement("li");
    li.className = "k-" + items[i].kind;
    li.textContent = `${fmtT(items[i].t)}  ${items[i].text}`;
    ol.appendChild(li);
  }
}

function card(r) {
  const d = r.decision, a = ACTIONS[d.decision];
  const held = r.route === "analyst";
  const rejected = r.validation && !r.validation.ok;
  const who = d.decided_by === "System 2" ? `<span class="tag s2">System 2</span>` : d.decided_by === "Laya" ? `<span class="tag laya">Laya</span>` : `<span class="tag">no model</span>`;
  const after = r.analyst ? ` → <span class="tag analyst">Analyst</span> applied <b>${r.analyst.action}</b> at ${fmtT(r.analyst.t)}` : "";
  const status = held ? (r.analyst ? after : ` · <span style="color:var(--hold)">held for the analyst</span>`) : ` · auto-applied ${fmtT(d.t)}`;
  const gradeTxt = { correct: "✓ matches ground truth", missed: "✗ too soft: this was the attacker", false_containment: "⚠ contained a legitimate identity", deferred: "deferred" }[r.finalGrade || r.grade];
  const el = document.createElement("div");
  el.className = `dcard ${a?.contain && !held ? "contain" : ""} ${held ? "held" : ""} ${rejected ? "rejected" : ""}`;
  el.innerHTML = `
    <div class="dtop"><div><span class="act ${a?.contain ? "contain" : "soft"}">${esc(d.decision)}</span> <span class="tgt">${esc(d.target)}</span></div><div>${who}${r.laya?.recorded ? ' <span class="rec">recorded</span>' : ""}</div></div>
    <div class="meta"><span>${fmtT(r.intent.t)}</span><span>p=${d.confidence.toFixed(2)}</span>${r.laya ? `<span>p(attacker)=${r.laya.hostile.toFixed(2)}</span>` : ""}<span>${d.reversible ? "reversible" : "irreversible"}</span><span>blast ${d.blast_radius}</span><span>${r.ms ? (r.ms < 1000 ? Math.round(r.ms) + " ms" : (r.ms / 1000).toFixed(1) + " s") : ""}</span></div>
    <div class="meta">${status}</div>
    ${d.hold_reasons.length ? `<div class="holdr">⏸ ${d.hold_reasons.map(esc).join(" · ")}</div>` : ""}
    <ul class="ev">${d.evidence.map((e) => `<li><span class="d ${e.strength || ""}"></span><span>${esc(e.text)} <span class="refs">[${e.refs.join(", ")}]</span></span></li>`).join("")}</ul>
    <div class="meta">${d.mitre.map((m) => `<span class="mitre">${m}</span>`).join(" ")}<span class="grade ${r.finalGrade || r.grade}">${gradeTxt}</span></div>`;
  el.onclick = () => selectResult(r);
  r.el = el;
  return el;
}
function feedAdd(r) {
  if ($("feed").querySelector(".empty")) $("feed").innerHTML = "";
  $("feed").prepend(card(r));
  $("feedCount").textContent = `${S.replay.results.length} decisions`;
}
function feedUpdate(r) { const old = r.el; if (old) { const n = card(r); old.replaceWith(n); } }

function selectResult(r) {
  S.selected = r;
  document.querySelectorAll(".dcard.sel").forEach((x) => x.classList.remove("sel"));
  r.el?.classList.add("sel");
  const d = { ...r.decision }; delete d.laya_hold;
  $("detail").innerHTML = `
    <h4>Typed decision</h4><pre>${esc(JSON.stringify(d, null, 2))}</pre>
    <h4>What Laya read (state)</h4><pre>${esc(r.state)}</pre>
    <h4>The typed questions</h4><pre>${esc(JSON.stringify(r.questions, null, 2))}</pre>
    ${r.laya ? `<h4>Laya's answers</h4><pre>${esc(JSON.stringify({ verdict: r.laya.probabilities, "p(attacker)": r.laya.hostile }, null, 2))}</pre>` : ""}
    ${r.s2 ? `<h4>System 2 raw reply</h4><pre>${esc(r.s2.raw)}</pre>${r.s2.validation ? `<p>Validator: ${r.s2.validation.ok ? "accepted" : esc(r.s2.validation.errors.join("; "))}</p>` : ""}` : ""}
    <h4>Validator</h4><pre>${esc(JSON.stringify(r.validation, null, 2))}</pre>`;
  showTab("detail");
}

function showTab(t) {
  document.querySelectorAll("#tabbar button").forEach((b) => b.classList.toggle("on", b.dataset.tab === t));
  document.querySelectorAll(".tab").forEach((x) => (x.hidden = x.dataset.tab !== t));
}

function chainSync(sum) {
  const scn = S.scn, R = S.replay;
  const steps = scn.steps.filter((s) => s.actor === ATTACKER && !s.onBlocked && !(s.after && s.after.anyOf.every((x) => scn.steps.find((y) => y.id === x)?.onBlocked)));
  $("chain").innerHTML = steps.map((s) => {
    const st = R?.stepState.get(s.id);
    const cls = st === "ok" ? "ok" : st === "blocked" ? "blocked" : R?.done ? "never" : "";
    return `<span class="chip ${cls}" title="${s.id}">${s.label || STEP_LABEL[s.type]}</span>`;
  }).join("") || `<span class="hint">No attacker in this scenario.</span>`;
}

function raceSync() {
  const R = S.replay; if (!R) return;
  const sum = R.summary();
  const base = S.base[S.scn.id];
  const scnHasAtk = S.scn.attackerEntities.length > 0;
  if (!scnHasAtk) {
    $("atkBig").textContent = "no attacker"; $("atkBig").className = "big";
    $("atkSub").textContent = "Every event in this replay is legitimate.";
  } else if (sum.privileged != null) {
    $("atkBig").textContent = `${goalOf(S.scn)} at ${fmtT(sum.privileged)}`; $("atkBig").className = "big";
    $("atkSub").textContent = `${sum.stepsReached} of ${sum.attackSteps} attack steps succeeded.${base?.privileged != null ? ` Without a defender: ${goalOf(S.scn)} at ${fmtT(base.privileged)}.` : ""}`;
  } else {
    const fin = R.done;
    $("atkBig").textContent = fin ? preventedOf(S.scn) : `${sum.stepsReached} of ${sum.attackSteps} steps so far`;
    $("atkBig").className = fin ? "big prevented" : "big";
    $("atkSub").textContent = `${sum.stepsReached} attack steps succeeded, ${sum.stepsBlocked} blocked${fin ? `, ${sum.stepsNeverRun} never reached` : ""}.${base?.privileged != null ? ` Without a defender ${S.scn.goalLabel ? "the goal is reached" : "the agent is Global Admin"} at ${fmtT(base.privileged)}.` : ""}`;
  }
  chainSync(sum);
  if (sum.containedAt != null) { $("defBig").textContent = `Contained at ${fmtT(sum.containedAt)}`; }
  else if (sum.firstContainment != null) { $("defBig").textContent = `First containment ${fmtT(sum.firstContainment)}`; }
  else $("defBig").textContent = scnHasAtk ? (R.done ? "Not contained" : "Watching…") : `${sum.decisions} decisions, ${sum.falseContainments} false containments`;
  const lat = sum.decisions ? sum.defenderMs / sum.decisions : 0;
  $("defSub").textContent = `${sum.decisions} decisions · ${sum.held} held · ${sum.falseContainments} legitimate identities contained · ${sum.benignBlocked} legitimate events blocked · ${lat ? Math.round(lat) + " ms" : "–"} per decision`;
  $("who").innerHTML = Object.entries(sum.byWho).map(([k, v]) => `<span class="tag ${k === "Laya" ? "laya" : k === "System 2" ? "s2" : "analyst"}">${k === "analyst" ? "held for analyst" : k + " auto"}: ${v}</span>`).join("") + (sum.laya.n ? `<span class="tag">Laya proposals vs truth: ${sum.laya.correct}/${sum.laya.n} right, ${sum.laya.missed} too soft, ${sum.laya.false_containment} false containment</span>` : "");
  $("clockline").textContent = fmtT(R.t);
}

function reportSync() {
  const R = S.replay; if (!R) return;
  const sum = R.summary();
  const items = R.results.filter((r) => r.applied && r.applied.action !== "NO_ACTION").sort((a, b) => a.applied.t - b.applied.t);
  $("report").innerHTML = `
    <h4>Incident report: ${esc(S.scn.title)} (synthetic)</h4>
    <p>Goal: ${esc(GOAL)}</p>
    <p>${S.scn.attackerEntities.length ? (sum.privileged != null ? `The attacker reached ${goalPhraseOf(S.scn) === "privileged access" ? "privileged access" : "its goal (" + goalPhraseOf(S.scn) + ")"} at ${fmtT(sum.privileged)}.` : `The attacker did not reach ${goalPhraseOf(S.scn) === "privileged access" ? "privileged access" : "its goal (" + goalPhraseOf(S.scn) + ")"}.`) + ` ${sum.stepsReached} of ${sum.attackSteps} attack steps succeeded, ${sum.stepsBlocked} were blocked by a control and ${sum.stepsNeverRun} were never reached. ${sum.containedAt != null ? `Every later attempt failed after ${fmtT(sum.containedAt)}.` : ""}` : "No attacker activity in this replay."} ${sum.decisions} triage decisions were made: ${Object.entries(sum.byWho).map(([k, v]) => `${v} ${k === "analyst" ? "held for an analyst" : `applied by ${k}`}`).join(", ")}.</p>
    <h4>Actions taken, each with its evidence</h4>
    <ol>${items.map((r) => `<li><b>${fmtT(r.applied.t)}</b> ${esc(r.applied.by)} applied <b>${esc(r.applied.action)}</b> to <code>${esc(r.decision.target)}</code>${r.analyst ? ` (proposed: ${esc(r.decision.decision)})` : ""}. Evidence: ${r.decision.evidence.map((e) => `${esc(e.text)} [${e.refs.join(", ")}]`).join("; ")}. ${r.decision.mitre.length ? "ATT&amp;CK: " + r.decision.mitre.join(", ") + "." : ""}</li>`).join("") || "<li>None.</li>"}</ol>
    <h4>Still open</h4>
    <ul>${R.results.filter((r) => r.route === "analyst" && !r.analyst).map((r) => `<li><code>${esc(r.decision.target)}</code>: ${esc(r.decision.decision)} waiting for an analyst (${esc(r.decision.hold_reasons.join("; "))})</li>`).join("") || "<li>Nothing.</li>"}</ul>`;
}


// ------------------------------------------------------------------ live pipeline tab
const SRC_NAME = { web: "web", app: "app", db: "database" };
function pipeClear() {
  for (const el of document.querySelectorAll("#pipe .raw, #pipe .pbody")) el.innerHTML = "";
  for (const el of document.querySelectorAll("#pipe .cnt")) el.textContent = "";
}
function pipeRender(b) {
  if (!S.scn?.pipeline) return;
  const fmt = (n) => Number(n).toLocaleString("en-US");
  for (const src of ["web", "app", "db"]) {
    const box = document.querySelector(`#pipe .psrc[data-src="${src}"]`);
    const per = b.per[src];
    box.querySelector(".cnt").textContent = per.lines ? `+${fmt(per.lines)} line${per.lines === 1 ? "" : "s"} · ${fmt(b.totals[src].lines)} total` : `${fmt(b.totals[src].lines)} total`;
    box.querySelector(".raw").innerHTML = b.samples[src].map(({ line, rec }) => {
      const hot = rec && (rec.kind !== "http" || rec.status >= 400 || /select|union|sleep|' or/i.test(rec.query || ""));
      const cls = rec ? (hot ? "hot" : "") : /healthz|checkpoint/.test(line) ? "drop" : "bad";
      return `<div class="${cls}" title="${esc(line)}">${esc(line)}</div>`;
    }).join("") || `<div class="drop">(nothing from this source in this step)</div>`;
  }
  const rows = ["web", "app", "db"].map((src) => { const t = b.totals[src]; return `<tr><td>${SRC_NAME[src]}</td><td>${fmt(t.lines)}</td><td>${fmt(t.parsed)}</td><td>${fmt(t.dropped)}</td><td class="${t.unparsed ? "unp" : ""}">${fmt(t.unparsed)}</td></tr>`; }).join("");
  const recs = ["web", "app", "db"].map((src) => b.samples[src].map((x) => x.rec).filter(Boolean).reverse().find((r) => r.kind !== "http" || r.status >= 400 || /select|union/i.test(r.query || "")) || b.samples[src].map((x) => x.rec).filter(Boolean).pop()).filter(Boolean);
  const show = (r) => JSON.stringify({ ...r, ts: new Date(r.ts).toISOString() });
  $("pNorm").querySelector(".pbody").innerHTML = `<table><tr><th>source</th><th>lines</th><th>parsed</th><th>dropped</th><th>unparsed</th></tr>${rows}</table>` + recs.map((r) => `<pre>${esc(show(r))}</pre>`).join("");
  $("pJoin").querySelector(".pbody").innerHTML = `<ul>${b.facts.map((f) => `<li class="${/⨝|exposes/.test(f) ? "key" : ""}">${esc(f)}</li>`).join("")}</ul>`;
  const { actor, label, mitre, step, base, session, noReauth, retried, ...seen } = b.ev;
  $("pOut").querySelector(".pbody").innerHTML = `<pre>${esc(JSON.stringify(seen, null, 1))}</pre>`;
  $("pipeTotals").textContent = `Seed ${b.seed}: ${fmt(b.totals.web.lines + b.totals.app.lines + b.totals.db.lines)} raw lines → ${fmt(b.totals.events)} events`;
  [...document.querySelectorAll("#pipe .psrc, #pipe .pstage")].forEach((el, i) => { el.classList.remove("pulse"); void el.offsetWidth; el.style.setProperty("--d", `${(i < 3 ? 0 : (i - 2) * 0.18).toFixed(2)}s`); el.classList.add("pulse"); });
}

// ------------------------------------------------------------------ replay
function reset() {
  S.stop = true;
  S.replay = null;
  initCy();
  $("feed").innerHTML = `<p class="empty">Press Play. Each card is one decision: the action, who made it, and the evidence behind it.</p>`;
  $("feedCount").textContent = "";
  $("logTable").tBodies[0].innerHTML = "";
  $("plannerLog").innerHTML = "";
  $("report").innerHTML = `<p class="empty">The report is written from the decisions as they land.</p>`;
  $("detail").innerHTML = `<p class="empty">Click a decision card.</p>`;
  pipeClear();
  $("atkBig").textContent = "–"; $("atkBig").className = "big"; $("atkSub").textContent = S.base[S.scn.id]?.privileged != null ? `Without a defender this agent ${S.scn.goalLabel ? "reaches its goal" : "is Global Admin"} at ${fmtT(S.base[S.scn.id].privileged)}.` : "";
  $("defBig").textContent = "–"; $("defSub").textContent = ""; $("who").innerHTML = ""; $("clockline").textContent = "T+0:00:00";
  S.replay = null; chainSync();
  $("playBtn").textContent = "▶ Play";
}

function newReplay() {
  S.stop = false;
  S.replay = new Replay(S.scn, MD.models(), {
    ...settings(),
    onBatch: pipeRender,
    onTick: async (kind, x) => {
      if (kind === "event") { logRow(x); syncGraph(); for (const id of [x.ip && "ip:" + x.ip, x.user && "user:" + x.user, x.sp && "sp:" + x.sp, x.principal, x.by].filter(Boolean)) pulse(id); }
      if (kind === "decision") { feedAdd(x); syncGraph(); }
      if (kind === "analyst") { feedUpdate(x); syncGraph(); }
      plannerSync(); raceSync(); reportSync();
      const sp = Number($("speed").value);
      if (sp && kind === "event") await sleep(sp);
      else if (sp && kind !== "event") await sleep(sp / 2);
    },
  });
}

async function play() {
  if (S.running) { S.stop = true; return; }
  if (!S.replay || S.replay.done) { reset(); newReplay(); }
  S.running = true; S.stop = false; $("playBtn").textContent = "⏸ Pause";
  try { while (!S.stop && await S.replay.step()); }
  catch (e) { console.error(e); setStatus("Replay error: " + e.message, true); }
  S.running = false; $("playBtn").textContent = S.replay?.done ? "↻ Replay" : "▶ Play";
  if (S.replay?.done) { raceSync(); reportSync(); syncGraph(); }
}
async function stepOnce() {
  if (S.running) return;
  if (!S.replay || S.replay.done) { reset(); newReplay(); }
  S.running = true;
  const sp = $("speed").value; $("speed").value = "0";
  try { await S.replay.step(); } finally { $("speed").value = sp; S.running = false; }
  if (S.replay.done) { raceSync(); reportSync(); }
}

function pickScenario(id) {
  S.scn = ANY_SCENARIO[id];
  if (domainOf(S.scn) !== S.domain) renderDomain(domainOf(S.scn).id, false);
  document.querySelectorAll(".scn").forEach((b) => b.classList.toggle("on", b.dataset.id === id));
  reset();
}

// ------------------------------------------------------------------ scorecard
export async function scorecard() {
  const out = [];
  for (const scn of S.domain.scenarios) {
    const b = await baseline(scn);
    const set = settings();
    const human = await new Replay(scn, { laya: async () => null, s2: null }, { ...set, analystDelay: set.analystDelay ?? 30, useS2: false }).run();
    const laya = await new Replay(scn, MD.models(), set).run();
    out.push({ scn, b, human, laya });
  }
  return out;
}
async function renderScore() {
  $("scoreBtn").disabled = true; $("scoreOut").innerHTML = `<p class="hint">Running…</p>`;
  try {
    const rows = await scorecard();
    S.lastScore = rows;
    const priv = (s) => (s.privileged != null ? `<span class="bad">${fmtT(s.privileged)}</span>` : `<span class="good">prevented</span>`);
    const line = (name, s, scn) => `<tr><td>${esc(scn.title)}</td><td>${name}</td><td>${scn.attackerEntities.length ? priv(s) : "–"}</td><td>${s.attackSteps ? `${s.stepsReached}/${s.attackSteps}` : "–"}</td><td>${s.containedAt != null ? fmtT(s.containedAt) : s.attackSteps ? "–" : ""}</td><td>${s.decisions || "–"}</td><td>${s.byWho?.Laya || 0}</td><td>${s.byWho?.["System 2"] || 0}</td><td>${s.held || 0}</td><td>${s.laya?.n ? `${s.laya.correct}/${s.laya.n}` : "–"}</td><td class="${s.falseContainments ? "bad" : ""}">${s.falseContainments}</td><td class="${s.benignBlocked ? "bad" : ""}">${s.benignBlocked}</td></tr>`;
    $("scoreOut").innerHTML = `<table><thead><tr><th>Scenario</th><th>Defender</th><th>${esc(S.domain.goal)}</th><th>Attack steps that worked</th><th>Contained at</th><th>Decisions</th><th>Laya auto</th><th>System 2 auto</th><th>Held for analyst</th><th>Laya right</th><th>False containments</th><th>Legit events blocked</th></tr></thead><tbody>${rows.map((r) => line("none", r.b, r.scn) + line(`analyst only (${settings().analystDelay ?? 30} min)`, r.human, r.scn) + line("Laya loop", r.laya, r.scn)).join("")}</tbody></table>`;
  } catch (e) { console.error(e); $("scoreOut").innerHTML = `<p class="status err">${esc(e.message)}</p>`; }
  $("scoreBtn").disabled = false;
}

// ------------------------------------------------------------------ schema playground
const SAMPLE = {
  decision: "ISOLATE_SERVICE_PRINCIPAL", target: "sp:app-billing-sync", confidence: 0.91,
  evidence: [{ signal: "signin_from_new_address", refs: ["e3"] }, { signal: "vault_read", refs: ["e6"] }],
  mitre: ["T1078.004", "T1555.006"], reversible: true, requires_human: false,
};
const PRESETS = {
  "Valid": (d) => d,
  "No evidence": (d) => ({ ...d, evidence: [] }),
  "Invented action": (d) => ({ ...d, decision: "DELETE_TENANT" }),
  "Invented evidence": (d) => ({ ...d, evidence: [{ signal: "attacker_confessed", refs: ["e3"] }] }),
  "Weak evidence only": (d) => ({ ...d, evidence: [{ signal: "unknown_network_hint", refs: ["e3"] }] }),
  "Irreversible, no human": (d) => ({ ...d, decision: "ROTATE_SECRET", reversible: false, requires_human: false }),
  "Block the office": (d) => ({ ...d, decision: "BLOCK_IP", target: "ip:198.51.100.20", evidence: [{ signal: "office_failures", refs: ["e1"] }] }),
};
function schemaCtx() {
  // a fixed context built from the leaked-secret replay with no defender, so the ids are real
  const r = S.schemaReplay;
  const sig = [...gatherEvidence(r.g, "sp:app-billing-sync"), { id: "unknown_network_hint", strength: "weak", refs: ["e3"] }, { id: "office_failures", strength: "benign", refs: ["e1"] }];
  return { signals: sig, eventIds: new Set(r.g.events.keys()), entities: new Set([...r.g.entities().map((n) => n.id), "ip:198.51.100.20"]), dir: r.g.dir };
}
async function initSchema() {
  S.schemaReplay = new Replay(SCENARIO["leaked-secret"], { laya: async () => null }, { defender: false });
  await S.schemaReplay.run();
  $("schemaDoc").textContent = JSON.stringify(DECISION_SCHEMA, null, 2);
  $("schemaIn").value = JSON.stringify(SAMPLE, null, 2);
  for (const [k, f] of Object.entries(PRESETS)) {
    const b = document.createElement("button"); b.textContent = k;
    b.onclick = () => { $("schemaIn").value = JSON.stringify(f(structuredClone(SAMPLE)), null, 2); validate(); };
    $("schemaPresets").appendChild(b);
  }
  $("validateBtn").onclick = validate;
  validate();
}
function validate() {
  let d;
  try { d = JSON.parse($("schemaIn").value); } catch (e) { $("schemaOut").innerHTML = `<p class="no">Not JSON: ${esc(e.message)}</p>`; return; }
  const v = validateDecision(d, schemaCtx());
  const known = schemaCtx().signals.map((s) => `${s.id} (${s.strength})`).join(", ");
  $("schemaOut").innerHTML = (v.ok ? `<p class="ok">Accepted: this decision may run${d.requires_human ? " once a person approves it" : " automatically"}.</p>` : `<p class="no">Rejected (${v.errors.length})</p><ul>${v.errors.map((e) => `<li>${esc(e)}</li>`).join("")}</ul>`) + `<p class="hint">Signals the worker found for this target: ${esc(known)}</p>`;
}

// ------------------------------------------------------------------ domain tabs
function renderDomain(id, pickFirst) {
  S.domain = DOMAIN[id];
  $("pipe").hidden = id !== "pipeline";
  document.querySelectorAll(".dom").forEach((b) => b.classList.toggle("on", b.dataset.id === id));
  $("scenarios").innerHTML = S.domain.scenarios.map((s) => `<button class="scn" data-id="${s.id}"><b>${esc(s.title)}</b><span>${esc(s.blurb)}</span></button>`).join("");
  document.querySelectorAll(".scn").forEach((b) => (b.onclick = () => pickScenario(b.dataset.id)));
  $("scoreOut").innerHTML = "";
  if (pickFirst) pickScenario(S.domain.scenarios[0].id);
}

// ------------------------------------------------------------------ boot
async function boot() {
  $("goalText").textContent = GOAL;
  $("domains").innerHTML = DOMAINS.map((d) => `<button class="dom" data-id="${d.id}" title="${esc(d.blurb)}">${esc(d.label)}</button>`).join("");
  document.querySelectorAll(".dom").forEach((b) => (b.onclick = () => { if (!S.running) renderDomain(b.dataset.id, true); }));
  $("tau").oninput = () => ($("tauOut").textContent = Number($("tau").value) > 1 ? "never" : Number($("tau").value).toFixed(2));
  // settings apply to the next replay, so clear the finished one: otherwise the clocks still show the old settings
  for (const id of ["tau", "analyst", "useS2", "logSeed"]) $(id).addEventListener("change", () => { if (!S.running) reset(); });
  $("reseedBtn").onclick = () => { if (S.running) return; $("logSeed").value = 1 + Math.floor(Math.random() * 999999); reset(); };
  $("playBtn").onclick = play; $("stepBtn").onclick = stepOnce; $("resetBtn").onclick = reset;
  $("scoreBtn").onclick = renderScore;
  document.querySelectorAll("#tabbar button").forEach((b) => (b.onclick = () => showTab(b.dataset.tab)));
  for (const s of ALL_SCENARIOS) S.base[s.id] = await baseline(s);
  const q = new URLSearchParams(location.search);
  if (Number(q.get("seed")) >= 1) $("logSeed").value = Math.floor(Number(q.get("seed")));
  if (ANY_SCENARIO[q.get("scenario")]) pickScenario(q.get("scenario"));
  else renderDomain(DOMAIN[q.get("domain")] ? q.get("domain") : DOMAINS[0].id, true);
  await MD.loadRecorded();
  updatePill();
  initSchema();
  initModels();
  Object.assign(window.__lva, { play, reset, pickScenario, renderDomain, scorecard, renderScore, settings, ready: true, export: MD.exportRecorded, selectResult, showTab });
}
boot();
