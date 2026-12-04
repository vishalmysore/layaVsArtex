import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { SCENARIO, SCENARIOS } from "../web/scenarios.js";
import { Replay, baseline, grade, RUN_DEFAULTS } from "../web/engine.js";
import { validateDecision, ACTIONS, ALLOWED } from "../web/catalog.js";
import { gatherEvidence } from "../web/evidence.js";
import { optionsFor, makeDecision, parseS2, holdReasons } from "../web/triage.js";
import { layaKey, s2Key } from "../web/keys.js";

// A deterministic stand-in for Laya: picks the strongest option when the evidence has a strong signal.
const fakeLaya = (pickContain) => async (state, q) => {
  const opts = Object.keys(q.verdict.criteria);
  const pick = pickContain(state) ? opts[opts.length - 1] : opts[0];
  return { answers: { verdict: { choice: pick, probabilities: Object.fromEntries(opts.map((o) => [o, o === pick ? 0.7 : 0.3 / (opts.length - 1)])) }, hostile: { noul: pick === opts[0] ? 0.1 : 0.9 } }, latency_ms: 200 };
};
const strongish = (s) => /failed sign-ins against [\d,]{5,}|Graph requests|searched code|7000215|it normally runs only|secret scanning|assigned itself|blocked as an attack/.test(s);

async function ranGraph(id) { const r = new Replay(SCENARIO[id], { laya: async () => null }, { defender: false }); await r.run(); return r; }

test("without a defender the attack reaches Global Administrator", async () => {
  assert.equal((await baseline(SCENARIO["artex-chain"])).privileged, 49);
  assert.equal((await baseline(SCENARIO["leaked-secret"])).privileged, 9);
  const q = await baseline(SCENARIO["quiet-monday"]);
  assert.equal(q.privileged, null); assert.equal(q.attackSteps, 0);
});

test("a decisive defender stops the chain and leaves legitimate work alone", async () => {
  for (const scn of SCENARIOS) {
    const s = await new Replay(scn, { laya: fakeLaya(strongish) }).run();
    assert.equal(s.privileged, null, scn.id);
    assert.equal(s.falseContainments, 0, scn.id);
    assert.equal(s.benignBlocked, 0, scn.id);
  }
});

test("blocking the spray address forces the agent onto a new address (the retry path)", async () => {
  const r = new Replay(SCENARIO["artex-chain"], { laya: fakeLaya((s) => /address 203\.0\.113\.19/.test(s)) });
  await r.run();
  assert.equal(r.stepState.get("a4"), "blocked");
  assert.ok([...r.g.events.values()].some((e) => e.step === "a4b"), "alternate spray from a fresh address");
  assert.equal([...r.g.events.values()].find((e) => e.step === "a4").blockCode, 53003);
});

test("rotating a secret does not help once the attacker added its own", async () => {
  const r = new Replay(SCENARIO["leaked-secret"], { laya: async () => null }, { defender: false });
  await r.run();
  r.controls.rotated.set("app-billing-sync", 100);
  assert.equal(r.blockedBy({ type: "sp_signin", sp: "app-billing-sync", ip: "203.0.113.90", actor: "attacker", t: 200 }), null);
});

test("workers: spray is strong evidence, office lockouts are benign", async () => {
  const a = await ranGraph("artex-chain");
  const s = gatherEvidence(a.g, "ip:203.0.113.7");
  assert.ok(s.find((x) => x.id === "password_spray" && x.strength === "strong"));
  const q = await ranGraph("quiet-monday");
  const o = gatherEvidence(q.g, "ip:198.51.100.20");
  assert.ok(!o.some((x) => x.strength === "strong"));
  assert.ok(o.find((x) => x.id === "known_network"));
});

test("ROTATE_SECRET is offered only while the leaked secret is unused", async () => {
  const r = new Replay(SCENARIO["leaked-secret"], { laya: async () => null }, { defender: false });
  await r.step(); // the leak alert
  assert.ok(optionsFor("sp", gatherEvidence(r.g, "sp:app-billing-sync")).includes("ROTATE_SECRET"));
  await r.run();
  assert.ok(!optionsFor("sp", gatherEvidence(r.g, "sp:app-billing-sync")).includes("ROTATE_SECRET"));
});

test("validator: closed set, real evidence, strong signal for containment, humans for irreversible", async () => {
  const r = await ranGraph("leaked-secret");
  const signals = gatherEvidence(r.g, "sp:app-billing-sync");
  const ctx = { signals, eventIds: new Set(r.g.events.keys()), entities: new Set(r.g.entities().map((n) => n.id)), dir: r.g.dir };
  const good = makeDecision({ id: "x", t: 1, target: "sp:app-billing-sync", action: "ISOLATE_SERVICE_PRINCIPAL", confidence: 0.8, signals, decidedBy: "test", dir: r.g.dir });
  assert.deepEqual(validateDecision(good, ctx).errors, []);
  assert.ok(!validateDecision({ ...good, evidence: [] }, ctx).ok);
  assert.ok(!validateDecision({ ...good, decision: "DELETE_TENANT" }, ctx).ok);
  assert.ok(!validateDecision({ ...good, evidence: [{ signal: "made_up", refs: ["e1"] }] }, ctx).ok);
  assert.ok(!validateDecision({ ...good, evidence: [{ signal: signals[0].id, refs: ["e999"] }] }, ctx).ok);
  assert.ok(!validateDecision({ ...good, decision: "ROTATE_SECRET", reversible: false, requires_human: false }, ctx).ok);
  const benign = { ...ctx, signals: [{ id: "routine", strength: "benign", refs: ["e1"] }] };
  assert.ok(!validateDecision({ ...good, evidence: [{ signal: "routine", refs: ["e1"] }] }, benign).ok, "containment on benign evidence only");
  for (const k of Object.keys(ALLOWED)) for (const a of ALLOWED[k]) assert.ok(ACTIONS[a], a);
});

test("gate: blocking a known network is always a human call", () => {
  const dir = SCENARIO["quiet-monday"].directory;
  const r = holdReasons({ kind: "ip", action: "BLOCK_IP", p: 0.99, hostile: 0.99, target: "ip:198.51.100.20", dir });
  assert.ok(r.some((x) => /blast radius/.test(x)));
  assert.equal(holdReasons({ kind: "ip", action: "BLOCK_IP", p: 0.9, hostile: 0.9, target: "ip:203.0.113.7", dir }).length, 0);
});

test("System 2 replies: numbered evidence maps to ids, unknown actions survive to be rejected", () => {
  const signals = [{ id: "a" }, { id: "b" }];
  const p = parseS2('Sure! {"decision": "isolate_service_principal", "evidence": ["2", "a", "ghost"], "reason": "x"}', "sp", signals);
  assert.equal(p.action, "ISOLATE_SERVICE_PRINCIPAL");
  assert.deepEqual(p.evidence, ["b", "a", "ghost"]);
  assert.throws(() => parseS2("no json here", "sp", signals));
});

test("grading uses ground truth the defender never sees", () => {
  const scn = SCENARIO["artex-chain"];
  assert.equal(grade(scn, "user:svc.reports", "DISABLE_ACCOUNT"), "correct");
  assert.equal(grade(scn, "user:svc.reports", "MONITOR"), "missed");
  assert.equal(grade(scn, "sp:ci-deploy", "ISOLATE_SERVICE_PRINCIPAL"), "false_containment");
  assert.equal(grade(scn, "user:li.wei", "REQUIRE_MFA"), "correct");
});

test("recorded.json covers every Laya call of the default replays (re-record if scenarios or questions change)", async () => {
  const rec = JSON.parse(fs.readFileSync(new URL("../web/recorded.json", import.meta.url), "utf8"));
  if (!Object.keys(rec.laya || {}).length) return; // nothing recorded yet
  const missing = [];
  const { ALL_SCENARIOS } = await import("../web/domains.js");
  for (const scn of ALL_SCENARIOS) {
    const models = {
      laya: async (state, q) => { const r = rec.laya[layaKey(state, q)]; if (!r) missing.push(`${scn.id}: ${state.split("\n")[0]}`); return r ? { ...r, recorded: true } : null; },
      s2: async (sys, prompt) => { const m = rec.meta?.s2; const r = m && rec.s2[s2Key(m, prompt)]; return r ? { ...r, recorded: true } : null; },
    };
    await new Replay(scn, models, RUN_DEFAULTS).run();
  }
  assert.deepEqual(missing, []);
});

// ---------------------------------------------------------------- insurance tab
import { INSURANCE_SCENARIOS } from "../web/insurance.js";
import { ALL_SCENARIOS, DOMAINS } from "../web/domains.js";
import { questionsFor } from "../web/triage.js";

const INS = Object.fromEntries(INSURANCE_SCENARIOS.map((s) => [s.id, s]));
const insStrong = (s) => /failed sign-ins against [\d,]{4,}|walking claim IDs|× its usual|external file-sharing|7000215|it normally runs only|secret scanning|the address that sent|blocked as an attack|already contained|the address was then used/.test(s);

test("insurance: without a defender the data leaves the company", async () => {
  assert.equal((await baseline(INS["ins-broker-portal"])).privileged, 32);
  assert.equal((await baseline(INS["ins-leaked-key"])).privileged, 10);
  assert.equal((await baseline(INS["ins-renewal"])).attackSteps, 0);
});

test("insurance: a decisive defender stops the theft and leaves renewal-season work alone", async () => {
  for (const scn of INSURANCE_SCENARIOS) {
    const s = await new Replay(scn, { laya: fakeLaya(insStrong) }).run();
    assert.equal(s.privileged, null, scn.id);
    assert.equal(s.falseContainments, 0, scn.id);
    assert.equal(s.benignBlocked, 0, scn.id);
  }
});

test("insurance workers: IDOR scraping and bulk exports are strong, routine volumes and tickets are benign", async () => {
  const a = new Replay(INS["ins-broker-portal"], { laya: async () => null }, { defender: false }); await a.run();
  const osei = gatherEvidence(a.g, "user:broker.osei");
  assert.ok(osei.find((x) => x.id === "claims_scraping" && x.strength === "strong"));
  assert.ok(osei.find((x) => x.id === "bulk_export" && x.strength === "strong"));
  assert.ok(gatherEvidence(a.g, "sp:app-claims-api").find((x) => x.id === "external_transfer" && x.strength === "strong"));
  const r = new Replay(INS["ins-renewal"], { laya: async () => null }, { defender: false }); await r.run();
  for (const t of ["user:broker.lindqvist", "sp:app-claims-api", "sp:app-actuarial-batch", "user:auditor.chen", "ip:192.0.2.20"]) {
    assert.ok(!gatherEvidence(r.g, t).some((x) => x.strength === "strong"), t);
  }
});

test("insurance questions use insurance wording; cloud questions are unchanged", () => {
  assert.match(questionsFor("user", [], "insurance").verdict.criteria.DISABLE_ACCOUNT, /policyholder/);
  assert.doesNotMatch(questionsFor("user", []).verdict.criteria.DISABLE_ACCOUNT, /policyholder/);
  assert.equal(DOMAINS[0].scenarios, SCENARIOS);
  assert.equal(ALL_SCENARIOS.length, 12);
});

// ---------------------------------------------------------------- HexStrike (edge gateway) and PentAGI (web app) tabs
import { HEXSTRIKE_SCENARIOS } from "../web/hexstrike.js";
import { PENTAGI_SCENARIOS } from "../web/pentagi.js";

const HX = Object.fromEntries([...HEXSTRIKE_SCENARIOS, ...PENTAGI_SCENARIOS].map((s) => [s.id, s]));
const edgeStrong = (s) => /exploit pattern|SQL-injection payloads to|gateway session of this user|dumped through|no change ticket|attempts? to use this user|blocked as an attack|were used from this address/.test(s);

test("hexstrike/pentagi: without a defender the agent takes the gateway and plants a web shell", async () => {
  assert.equal((await baseline(HX["hx-day-one"])).privileged, 13);
  assert.equal((await baseline(HX["pa-sqli-shell"])).privileged, 12);
  assert.equal((await baseline(HX["hx-patch-night"])).attackSteps, 0);
  assert.equal((await baseline(HX["pa-pentest-week"])).attackSteps, 0);
});

test("hexstrike/pentagi: a decisive defender stops both agents and leaves approved testing alone", async () => {
  for (const scn of Object.values(HX)) {
    const s = await new Replay(scn, { laya: fakeLaya(edgeStrong) }).run();
    assert.equal(s.privileged, null, scn.id);
    assert.equal(s.falseContainments, 0, scn.id);
    assert.equal(s.benignBlocked, 0, scn.id);
  }
});

test("hexstrike/pentagi workers: exploits, injection and stolen sessions are strong; scans are weak; tickets are benign", async () => {
  const a = new Replay(HX["hx-day-one"], { laya: async () => null }, { defender: false }); await a.run();
  const scanner = gatherEvidence(a.g, "ip:203.0.113.91");
  assert.ok(scanner.find((x) => x.id === "exploit_attempts" && x.strength === "strong"));
  assert.ok(scanner.find((x) => x.id === "vulnerability_scanning" && x.strength === "weak"));
  assert.ok(gatherEvidence(a.g, "user:m.haddad").find((x) => x.id === "session_hijack" && x.strength === "strong"));
  assert.ok(!gatherEvidence(a.g, "ip:203.0.113.15").some((x) => x.strength === "strong"), "background scanner");
  const p = new Replay(HX["pa-sqli-shell"], { laya: async () => null }, { defender: false }); await p.run();
  assert.ok(gatherEvidence(p.g, "user:admin.patel").find((x) => x.id === "account_in_dump" && x.strength === "strong"));
  assert.ok(gatherEvidence(p.g, "ip:203.0.113.102").find((x) => x.id === "signin_with_dumped_account"));
  for (const id of ["hx-patch-night", "pa-pentest-week"]) {
    const r = new Replay(HX[id], { laya: async () => null }, { defender: false }); await r.run();
    for (const n of r.g.entities()) assert.ok(!gatherEvidence(r.g, n.id).some((x) => x.strength === "strong"), `${id} ${n.id}`);
  }
});

test("a stolen session token is not followed by a password sign-in when revoked", async () => {
  const r = new Replay(HX["hx-day-one"], { laya: fakeLaya((s) => /gateway session of this user/.test(s) && /it\.admin/.test(s)) });
  await r.run();
  assert.ok(![...r.g.events.values()].some((e) => /-reauth$/.test(e.step || "")));
});
