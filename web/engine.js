// The replay engine: attack script + log stream + the defender's goals -> planner -> workers -> graph loop.
//
// Time is simulated (minutes since the first event). The defender's own thinking time is real: each decision lands
// at (event time + measured model latency), so a slow model genuinely loses the race. Analyst decisions land after
// the configured analyst delay.
import { IncidentGraph } from "./graph.js";
import { ACTIONS, CONTAIN_BEST, fingerprint, entityKind, entityName } from "./catalog.js";
import { gatherEvidence } from "./evidence.js";
import { triage, GATE_DEFAULTS } from "./triage.js";
import { ATTACKER, BENIGN } from "./scenarios.js";
import { LogPipeline } from "./pipeline.js";

export const GOAL = "Contain any identity or address showing ARTEX-style behaviour, without disrupting legitimate work.";

export const RUN_DEFAULTS = {
  defender: true,
  analystDelay: 30,   // minutes until a held decision is handled; null = no analyst on shift
  useS2: true,        // let System 2 take held decisions when it is loaded
  ...GATE_DEFAULTS,
};

const BLOCK_TEXT = { 53003: "blocked by Conditional Access", 50057: "account disabled", 50076: "MFA required and not completed", 7000112: "application disabled", 7000215: "invalid client secret", session: "session revoked" };

/** What the analyst does with a held decision (simulated: a competent analyst who knows the ground truth). */
export function analystChoice(scn, target, proposal) {
  if (scn.attackerEntities.includes(target)) return CONTAIN_BEST[entityKind(target)];
  return ACTIONS[proposal]?.contain || proposal === "ESCALATE_TO_HUMAN" ? "MONITOR" : proposal;
}

/** Grade an action on a target: "correct" | "missed" (too soft on an attacker) | "false_containment". */
export function grade(scn, target, action) {
  const bad = scn.attackerEntities.includes(target);
  const contain = ACTIONS[action]?.contain;
  if (bad) return contain ? "correct" : action === "ESCALATE_TO_HUMAN" ? "deferred" : "missed";
  if (!contain) return action === "ESCALATE_TO_HUMAN" ? "deferred" : "correct";
  if (action === "REQUIRE_MFA") return "correct"; // harmless for a user who already has MFA
  return "false_containment";
}

export class Replay {
  /**
   * @param scn     scenario
   * @param models  { laya, s2 } (see triage.js); laya may return null when nothing is loaded or recorded
   * @param opts    RUN_DEFAULTS + { onTick(kind, payload) async }
   */
  constructor(scn, models, opts = {}) {
    this.scn = scn; this.models = models; this.o = { ...RUN_DEFAULTS, ...opts };
    this.g = new IncidentGraph(scn.directory);
    this.queue = []; this.seq = 0;
    this.stepState = new Map();  // step id -> "ok" | "blocked"
    this.scheduled = new Set();
    this.controls = { ip: new Map(), disabled: new Map(), mfa: new Map(), revoked: new Map(), rotated: new Map(), monitor: new Map() };
    this.lastSignin = new Map();  // user -> t of last successful sign-in (a session starts there)
    this.intents = []; this.pendingTargets = new Set(); this.lastFp = new Map();
    this.log = [];        // planner log: { t, kind, text }
    this.results = [];    // triage results (decision + context)
    this.applied = [];    // { t, decision, by, action, target }
    this.nEvent = 0; this.nIntent = 0; this.stepEvent = new Map();
    this.t = 0; this.busy = 0; this.done = false;
    this.pipe = scn.pipeline ? new LogPipeline(scn.directory, { onBatch: this.o.onBatch, seed: this.o.logSeed ?? 1 }) : null;
    for (const s of scn.steps) if (s.at !== undefined) this.schedule(s, s.at);
  }

  schedule(step, t, extra = {}) {
    const key = step.id + (extra.suffix || "");
    if (this.scheduled.has(key)) return;
    this.scheduled.add(key);
    this.push({ t, kind: "step", step: { ...step, ...extra.override, id: key, base: step.base || step.id } });
  }
  push(item) { item.seq = this.seq++; this.queue.push(item); this.queue.sort((a, b) => a.t - b.t || a.seq - b.seq); }

  // ------------------------------------------------------------------------- controls
  isContained(id) { return this.g.nodes.get(id)?.status === "contained"; }

  /** Is this event stopped by a control in force at time t? Returns { code } or null. */
  blockedBy(ev) {
    // a control counts only from the moment it was applied (decisions take real time)
    const on = (m, k) => m.has(k) && m.get(k) <= ev.t;
    const c = this.controls;
    if (ev.ip && on(c.ip, ev.ip) && ev.type !== "secret_alert") return { code: 53003 };
    const user = ev.user || (ev.principal?.startsWith("user:") ? entityName(ev.principal) : null) || (ev.by?.startsWith("user:") ? entityName(ev.by) : null);
    if (user) {
      if (on(c.disabled, "user:" + user)) return { code: 50057 };
      if (ev.type === "signin" && on(c.mfa, user) && ev.mfa === "none") return { code: 50076 };
      if (ev.session && on(c.revoked, user) && c.revoked.get(user) > (this.lastSignin.get(user) ?? -1)) return { code: "session" };
    }
    const sp = ev.sp || (ev.principal?.startsWith("sp:") ? entityName(ev.principal) : null) || (ev.by?.startsWith("sp:") ? entityName(ev.by) : null);
    if (sp) {
      if (on(c.disabled, "sp:" + sp)) return { code: 7000112 };
      if (ev.type === "sp_signin" && on(c.rotated, sp)) {
        // a rotation only helps if the attacker has not already added a secret of its own
        const own = [...this.g.events.values()].some((e) => e.type === "cred_add" && e.app === sp && !e.ticket && !e.blocked && e.actor === ATTACKER);
        const legit = ev.actor !== ATTACKER && [...this.g.events.values()].some((e) => e.type === "cred_add" && e.app === sp && e.ticket && e.t > c.rotated.get(sp));
        if (ev.actor === ATTACKER ? !own : !legit) return { code: 7000215 };
      }
    }
    return null;
  }

  applyControl(d, t, by) {
    const tgt = d.target, kind = entityKind(tgt), name = entityName(tgt), act = d.action;
    const c = this.controls;
    if (act === "BLOCK_IP") c.ip.set(name, t);
    else if (act === "DISABLE_ACCOUNT" || act === "ISOLATE_SERVICE_PRINCIPAL") c.disabled.set(tgt, t);
    else if (act === "REQUIRE_MFA") c.mfa.set(name, t);
    else if (act === "REVOKE_SESSIONS") c.revoked.set(name, t);
    else if (act === "ROTATE_SECRET") c.rotated.set(name, t);
    else if (act === "MONITOR") c.monitor.set(tgt, t);
    const node = this.g.node(tgt);
    if (ACTIONS[act]?.contain) node.status = "contained";
    else if (act === "MONITOR" && node.status !== "contained") node.status = "monitor";
    else if (node.status === "flagged") node.status = "normal";
    node.lastAction = act;
    this.applied.push({ t, id: d.id, action: act, target: tgt, by, kind });
    this.note(t, "apply", `${by === "analyst" ? "Analyst applied" : by + " applied"} ${act} to ${tgt}`);
    // the hunt: containing something wakes the planner for everything linked to it
    if (ACTIONS[act]?.contain) {
      const linked = new Set();
      for (const e of this.g.edges.values()) {
        if (e.decision) continue;
        if (e.source === tgt && /^(ip|user|sp):/.test(e.target)) linked.add(e.target);
        if (e.target === tgt && /^(ip|user|sp):/.test(e.source)) linked.add(e.source);
      }
      for (const l of linked) this.enqueue(l, t, `hunt: linked to ${tgt}, which was just contained`);
    }
  }

  note(t, kind, text) { this.log.push({ t, kind, text }); }

  // ------------------------------------------------------------------------- planner
  enqueue(target, t, reason) {
    if (this.isContained(target) || this.pendingTargets.has(target)) return;
    this.pendingTargets.add(target);
    this.intents.push({ id: `d${++this.nIntent}`, target, t, reason });
    this.note(t, "intent", `assess ${target}: ${reason}`);
  }

  plan(ev, touched) {
    if (!this.o.defender) return;
    for (const id of touched) {
      const why = ev.blocked ? `blocked ${ev.type.replace("_", " ")} (${BLOCK_TEXT[ev.blockCode] || ev.blockCode})` : `new ${ev.type.replace("_", " ")} event`;
      this.enqueue(id, ev.t, why);
    }
  }

  async drain(t) {
    while (this.intents.length) {
      const it = this.intents.shift();
      this.pendingTargets.delete(it.target);
      if (this.isContained(it.target)) continue;
      const sig = gatherEvidence(this.g, it.target);
      const fp = fingerprint(sig.map((s) => ({ ...s, refs: [] })));
      if (!sig.length || this.lastFp.get(it.target) === fp) continue;   // nothing new to judge
      this.lastFp.set(it.target, fp);
      // the defender works one intent at a time, so a queue of intents costs real (simulated) time
      it.t = Math.max(it.t, this.t, this.busy);
      const r = await triage(this.g, it, { laya: this.models.laya, s2: this.o.useS2 ? this.models.s2 : null }, this.o);
      if (!r) continue;
      const tDec = it.t + r.ms / 60000;
      this.busy = tDec;
      r.decision.t = tDec;
      r.intent = it;
      r.grade = grade(this.scn, it.target, r.decision.decision);
      if (r.laya) r.layaGrade = grade(this.scn, it.target, r.laya.action);
      this.results.push(r);
      this.g.addDecision(r.decision);
      const node = this.g.node(it.target);
      if (r.route === "auto") {
        this.applyControl({ id: r.decision.id, target: it.target, action: r.decision.decision }, tDec, r.decision.decided_by);
        r.applied = { t: tDec, action: r.decision.decision, by: r.decision.decided_by };
      } else {
        if (node.status !== "contained") node.status = "flagged";
        if (this.o.analystDelay != null) {
          const action = analystChoice(this.scn, it.target, r.decision.decision);
          this.push({ t: tDec + this.o.analystDelay, kind: "analyst", result: r, action });
        }
        this.note(tDec, "hold", `${it.target}: ${r.decision.decision} held for the analyst (${r.decision.hold_reasons[0]})`);
      }
      await this.o.onTick?.("decision", r);
    }
  }

  // ------------------------------------------------------------------------- attacker / log stream
  runStep(step, t) {
    let ip = step.ip;
    if (step.ipOf) { const src = step.ipOf.find((id) => this.stepState.get(id) === "ok"); ip = this.g.events.get(this.stepEvent.get(src))?.ip; }
    let ev = { ...step, id: `e${++this.nEvent}`, step: step.id, t, ip };
    delete ev.at; delete ev.after; delete ev.onBlocked; delete ev.ipOf;
    const b = this.blockedBy(ev);
    if (b) { ev.blocked = true; ev.blockCode = b.code; }
    // pipeline scenarios: the event is written out as raw log lines and the defender gets back what the parsers rebuilt
    if (this.pipe) ev = this.pipe.ingest(ev);
    if (ev.type === "signin" && !ev.blocked) this.lastSignin.set(ev.user, t);
    this.stepState.set(step.id, ev.blocked ? "blocked" : "ok");
    this.stepEvent.set(step.id, ev.id);
    const touched = this.g.addEvent(ev);
    // what the script does next
    if (!ev.blocked) {
      for (const s of this.scn.steps) if (s.after?.anyOf.includes(step.base || step.id)) this.schedule(s, t + s.after.min);
      // a step retried after re-authentication continues the chain like the original
    } else {
      for (const s of this.scn.steps) if (s.onBlocked?.id === (step.base || step.id)) this.schedule(s, t + s.onBlocked.min);
      // sessions revoked: the agent knows the password, so it signs in again and retries (once)
      // (not for a stolen session token: that agent never knew the password)
      if (ev.blockCode === "session" && step.actor === ATTACKER && !step.retried && !step.noReauth) {
        const reauth = { id: `${step.base || step.id}-reauth`, actor: ATTACKER, type: "signin", user: ev.user || entityName(ev.principal), ip, mfa: "none", priorFails: 0, mitre: ["T1078.004"] };
        this.schedule(reauth, t + 2);
        this.schedule(step, t + 3, { suffix: "-retry", override: { retried: true, ipOf: undefined, ip } });
      }
    }
    // a retried step that succeeds unlocks the same followers as the original
    if (!ev.blocked && step.base && step.base !== step.id) this.stepState.set(step.base, "ok"), this.stepEvent.set(step.base, ev.id);
    return { ev, touched };
  }

  /** Advance one item. Returns false when the replay is over. */
  async step() {
    const item = this.queue.shift();
    if (!item) { this.done = true; return false; }
    this.t = Math.max(this.t, item.t);
    if (item.kind === "step") {
      const { ev, touched } = this.runStep(item.step, item.t);
      await this.o.onTick?.("event", ev);
      this.plan(ev, touched);
      await this.drain(item.t);
    } else if (item.kind === "analyst") {
      const r = item.result;
      if (!this.isContained(r.decision.target) || !ACTIONS[item.action]?.contain) {
        r.analyst = { t: item.t, action: item.action };
        r.applied = { t: item.t, action: item.action, by: "analyst" };
        r.finalGrade = grade(this.scn, r.decision.target, item.action);
        this.applyControl({ id: r.decision.id, target: r.decision.target, action: item.action }, item.t, "analyst");
        await this.o.onTick?.("analyst", r);
        await this.drain(item.t);
      }
    }
    return true;
  }

  async run() { while (await this.step()); return this.summary(); }

  // ------------------------------------------------------------------------- the scoreboard
  summary() {
    const scn = this.scn, evs = [...this.g.events.values()];
    const atk = evs.filter((e) => e.actor === ATTACKER);
    const ok = atk.filter((e) => !e.blocked);
    const priv = scn.privilegedStep ? evs.find((e) => (e.step === scn.privilegedStep || e.step?.startsWith(scn.privilegedStep + "-")) && !e.blocked) : null;
    const containTimes = this.applied.filter((a) => ACTIONS[a.action]?.contain && scn.attackerEntities.includes(a.target)).map((a) => a.t).sort((a, b) => a - b);
    const lastOk = ok.length ? Math.max(...ok.map((e) => e.t)) : null;
    const containedAt = containTimes.find((c) => !ok.some((e) => e.t > c)) ?? null;
    const mainSteps = scn.steps.filter((s) => s.actor === ATTACKER && !s.onBlocked && !(s.after && s.after.anyOf.every((x) => scn.steps.find((y) => y.id === x)?.onBlocked)));
    const reached = mainSteps.filter((s) => this.stepState.get(s.id) === "ok").length;
    const blocked = mainSteps.filter((s) => this.stepState.get(s.id) === "blocked").length;
    const count = (arr, k) => arr.filter((x) => x === k).length;
    const grades = this.results.map((r) => r.finalGrade || r.grade);
    const lgrades = this.results.filter((r) => r.laya).map((r) => r.layaGrade);
    const byWho = {};
    for (const r of this.results) { const k = r.route === "auto" ? r.decision.decided_by : "analyst"; byWho[k] = (byWho[k] || 0) + 1; }
    return {
      scenario: scn.id,
      firstAttack: atk.length ? Math.min(...atk.map((e) => e.t)) : null,
      privileged: priv ? priv.t : null,
      firstContainment: containTimes[0] ?? null,
      containedAt, lastAttackerSuccess: lastOk,
      attackSteps: mainSteps.length, stepsReached: reached, stepsBlocked: blocked, stepsNeverRun: mainSteps.length - reached - blocked,
      attackerEventsBlocked: atk.filter((e) => e.blocked).length,
      benignBlocked: evs.filter((e) => e.actor === BENIGN && e.blocked).length,
      falseContainments: this.applied.filter((a) => ACTIONS[a.action]?.contain && !scn.attackerEntities.includes(a.target) && a.action !== "REQUIRE_MFA").length,
      decisions: this.results.length, byWho,
      held: this.results.filter((r) => r.route === "analyst").length,
      validatorRejections: this.results.filter((r) => r.validation && !r.validation.ok).length + this.results.filter((r) => r.s2?.validation && !r.s2.validation.ok).length,
      final: { correct: count(grades, "correct"), missed: count(grades, "missed"), false_containment: count(grades, "false_containment"), deferred: count(grades, "deferred") },
      laya: { n: lgrades.length, correct: count(lgrades, "correct"), missed: count(lgrades, "missed"), false_containment: count(lgrades, "false_containment") },
      defenderMs: this.results.reduce((a, r) => a + r.ms, 0),
    };
  }
}

/** Run with no defender at all: how far the attack gets on its own. */
export async function baseline(scn) {
  const r = new Replay(scn, { laya: async () => null }, { defender: false });
  return r.run();
}
