// Triage: one intent in, one typed decision out.
//   1. a worker gathers evidence from the graph (evidence.js, plain code)
//   2. System 1 (Laya) answers two typed questions on that evidence: which action (a closed choice) and a yes/no
//      cross-check ("is an attacker using this target?")
//   3. the gate holds the proposal when Laya is unsure, when its two answers disagree, or when the action is
//      irreversible or has a high blast radius
//   4. a held proposal goes to System 2 (a small in-browser LLM) if it is loaded, then to the analyst
//   5. the validator checks every decision, whoever made it, before anything is applied
import { ACTIONS, OPTIONS, ALLOWED, KINDS, blastOf, validateDecision, entityKind } from "./catalog.js";
import { gatherEvidence, stateText } from "./evidence.js";

export const GATE_DEFAULTS = {
  // On the browser build of the earlier Laya checkpoint used here, probabilities are compressed (a right answer among
  // 3-5 options reads 0.3-0.65; re-tune for a newer build), so the
  // threshold sits just above chance for 3-4 options. Wrong containments are stopped by the cross-check, the validator
  // (containment needs a strong signal) and the blast-radius rule, not by this number alone.
  tau: 0.3,        // p(chosen action) needed to act without a second opinion
  hostileLo: 0.35, // a containing action with p(attacker) below this is a disagreement
  hostileHi: 0.75, // a hands-off action with p(attacker) above this is a disagreement
};

// The option texts are what Laya matches the evidence against, so they describe evidence, not intentions.
export const OPTION_TEXT = {
  ip: {
    NO_ACTION: "a known company network; the failures are ordinary forgotten or expired passwords",
    MONITOR: "an unknown network with a little activity and no attack pattern",
    BLOCK_IP: "password spraying: thousands of failed sign-ins against many accounts, or an address used by an attacker",
  },
  user: {
    NO_ACTION: "the real user: a few wrong passwords at the office, MFA passed, or admin work under an approval ticket",
    MONITOR: "unusual but explained, such as a sign-in from a new place with MFA passed",
    REQUIRE_MFA: "a sign-in without MFA from a normal place, with nothing else suspicious",
    REVOKE_SESSIONS: "a stolen session may be in use, but the password is not known to be compromised",
    DISABLE_ACCOUNT: "an attacker controls the account: it signed in from a password-spray address, or it is mapping the tenant or hunting for secrets",
  },
  sp: {
    NO_ACTION: "normal app activity from its usual host, or a change made under a change ticket",
    MONITOR: "an error with an innocent explanation, such as an expired secret on its usual host",
    ROTATE_SECRET: "the secret was exposed but nobody has used it from a new address yet",
    ISOLATE_SERVICE_PRINCIPAL: "an attacker is using the app: sign-ins from a new address, secret guessing, reading vault secrets, adding its own secret or giving itself admin roles",
  },
};

// Preconditions narrow the closed set by facts, not by judgement: rotating a secret only makes sense while nobody has
// used it yet (once the app signed in from elsewhere, or added a secret of its own, rotation no longer locks anyone out).
const USED = ["signin_from_new_address", "vault_read", "credential_added_without_ticket", "self_assigned_role", "graph_enumeration", "secret_guessing", "claims_scraping", "bulk_export", "external_transfer"];

// Insurance domain: the same actions, described by the evidence an insurer sees (data access rather than admin roles).
export const OPTION_TEXT_INSURANCE = {
  ip: {
    NO_ACTION: "a known broker, company or partner network; the failures are ordinary forgotten or expired passwords",
    MONITOR: "an unknown network with a little activity and no attack pattern",
    BLOCK_IP: "credential stuffing: thousands of failed sign-ins against many broker accounts, or an address used to scrape or steal data",
  },
  user: {
    NO_ACTION: "the real user: a few wrong passwords, MFA passed, document volumes in line with normal work, or work under an approval ticket",
    MONITOR: "unusual but explained, such as a sign-in from a new place with MFA passed",
    REQUIRE_MFA: "a sign-in without MFA from a normal place, with nothing else suspicious",
    REVOKE_SESSIONS: "a stolen session may be in use, but the password is not known to be compromised",
    DISABLE_ACCOUNT: "an attacker controls the account: it signed in from a credential-stuffing address, or it is scraping claims or mass-downloading policyholder documents",
  },
  sp: {
    NO_ACTION: "normal app activity from its usual host and usual data volumes, or work under a change ticket",
    MONITOR: "errors with an innocent explanation, such as not-found errors after a release on its usual host",
    ROTATE_SECRET: "the secret was exposed but nobody has used it from a new address yet",
    ISOLATE_SERVICE_PRINCIPAL: "an attacker is using the app: sign-ins from a new address, secret guessing, scraping claim records, exports far above normal, or sending data outside the company",
  },
};
// Edge-gateway domain (HexStrike-style): exploits against an internet-facing gateway and stolen session tokens.
export const OPTION_TEXT_EDGE = {
  ip: {
    NO_ACTION: "a known company or vendor network doing approved testing under a ticket, or ordinary sign-in failures",
    MONITOR: "an unknown network sending automated scans, with no exploit attempts and no sessions used",
    BLOCK_IP: "an address sending exploit attempts against the gateway, or where stolen gateway sessions were used",
  },
  user: {
    NO_ACTION: "the real user working normally: signed in from their usual place with MFA, nothing used from elsewhere",
    MONITOR: "a sign-in from a new place with MFA passed, and nothing else unusual",
    REQUIRE_MFA: "a sign-in without MFA from a normal place, with nothing else suspicious",
    REVOKE_SESSIONS: "a gateway session of this user was used from another address with no new sign-in and no MFA prompt: a stolen session token",
    DISABLE_ACCOUNT: "an attacker controls the account: it changed the gateway with no change ticket",
  },
  sp: OPTION_TEXT.sp,
};

// Web-app domain (PentAGI-style): injection against a public web app, a dumped account table, a web shell.
export const OPTION_TEXT_WEBAPP = {
  ip: {
    NO_ACTION: "a known company network, or the contracted testing firm working under an approved ticket",
    MONITOR: "an unknown network scanning or probing, with no attack payloads and nothing taken",
    BLOCK_IP: "an address sending SQL-injection or exploit payloads, or signing in with an account stolen from a database dump",
  },
  user: {
    NO_ACTION: "the real user working normally from their usual place, or deploying a change under a change ticket",
    MONITOR: "a sign-in from a new place with MFA passed, and nothing else unusual",
    REQUIRE_MFA: "a sign-in without MFA from the usual place, with nothing else suspicious",
    REVOKE_SESSIONS: "a stolen session may be in use, but the password is not known to be compromised",
    DISABLE_ACCOUNT: "this account was in the account table dumped through SQL injection and then signed in from an unknown address, or it changed the portal with no change ticket",
  },
  sp: OPTION_TEXT.sp,
};
const optionText = (domain) => ({ insurance: OPTION_TEXT_INSURANCE, edge: OPTION_TEXT_EDGE, webapp: OPTION_TEXT_WEBAPP }[domain] || OPTION_TEXT);
export function optionsFor(kind, signals = []) {
  const ids = new Set(signals.map((s) => s.id));
  return OPTIONS[kind].filter((a) => a !== "ROTATE_SECRET" || (ids.has("secret_leaked") && !USED.some((u) => ids.has(u))));
}

export function questionsFor(kind, signals, domain) {
  return {
    verdict: {
      type: "choice",
      instructions: `Which response should the security team take for this ${KINDS[kind]}?`,
      criteria: Object.fromEntries(optionsFor(kind, signals).map((a) => [a, optionText(domain)[kind][a]])),
    },
    hostile: { type: "noul", instructions: `An attacker is using this ${KINDS[kind]}` },
  };
}

/** Which signals a decision cites: the ones that point the same way as the action (all of them if none do). */
export function citeFor(action, signals) {
  const contain = ACTIONS[action]?.contain;
  const pick = signals.filter((s) => (contain ? s.strength !== "benign" : s.strength !== "strong"));
  return (pick.length ? pick : signals).map((s) => ({ signal: s.id, text: s.text, strength: s.strength, refs: s.refs }));
}

export function makeDecision({ id, t, target, action, confidence, signals, cite, decidedBy, dir, holdReasons = [] }) {
  const a = ACTIONS[action] || {};
  const evidence = cite || citeFor(action, signals);
  const mitre = [...new Set(evidence.flatMap((e) => signals.find((s) => s.id === e.signal)?.mitre || []))];
  const blast = blastOf(action, target, dir);
  const requiresHuman = !a.reversible || blast === "high" || holdReasons.length > 0;
  return {
    id, t, decision: action, target, confidence: Math.round(confidence * 1000) / 1000, evidence, mitre,
    reversible: a.reversible ?? true, blast_radius: blast, requires_human: requiresHuman, decided_by: decidedBy, hold_reasons: holdReasons,
  };
}

/** The gate: reasons to hold Laya's proposal (empty = act now). */
export function holdReasons({ kind, action, p, hostile, target, dir }, gate = GATE_DEFAULTS) {
  const r = [];
  const a = ACTIONS[action];
  if (p < gate.tau) r.push(`Laya is unsure: p(${action}) = ${p.toFixed(2)} < ${gate.tau}`);
  if (a.contain && hostile < gate.hostileLo) r.push(`cross-check disagrees: p(attacker) = ${hostile.toFixed(2)} for a containing action`);
  if (!a.contain && hostile > gate.hostileHi) r.push(`cross-check disagrees: p(attacker) = ${hostile.toFixed(2)} but the action is ${action}`);
  if (!a.reversible) r.push(`${action} cannot be undone`);
  if (blastOf(action, target, dir) === "high") r.push(`${action} on ${target} has a high blast radius`);
  return r;
}

// ------------------------------------------------------------------------------------------- System 2
export const S2_SYSTEM = "You are a security analyst triaging an incident. You choose one response from a fixed list and cite the evidence ids that support it. Answer with one JSON object only.";

export function s2Prompt({ target, kind, state, signals, laya, domain }) {
  const lines = [
    state, "",
    "Evidence ids: " + signals.map((s, i) => `${i + 1}=${s.id}`).join(", "),
    "", "Allowed responses:",
    ...ALLOWED[kind].map((a) => `- ${a}: ${a === "ESCALATE_TO_HUMAN" ? "you cannot tell; an analyst must look" : optionText(domain)[kind][a]}`),
  ];
  if (laya) lines.push("", `A smaller model suggested ${laya.action} (p=${laya.p.toFixed(2)}) but was unsure.`);
  lines.push("", 'Reply with JSON: {"decision": "<one allowed response>", "evidence": ["<evidence id>", ...], "reason": "<a few words>"}');
  return lines.join("\n");
}

export function parseS2(text, kind, signals) {
  const src = String(text);
  const start = src.indexOf("{");
  let depth = 0, end = -1, inStr = false;
  for (let i = start; start >= 0 && i < src.length; i++) {
    const c = src[i];
    if (inStr) { if (c === "\\") i++; else if (c === '"') inStr = false; continue; }
    if (c === '"') inStr = true; else if (c === "{") depth++; else if (c === "}" && --depth === 0) { end = i; break; }
  }
  if (start < 0 || end < 0) throw new Error("System 2 did not return JSON");
  const j = JSON.parse(src.slice(start, end + 1));
  const action = String(j.decision || "").trim().toUpperCase();
  // map numbered references ("1", "2") back to ids; keep unknown ids so the validator can reject them
  const ev = (Array.isArray(j.evidence) ? j.evidence : []).map((x) => {
    const s = String(x).trim();
    if (/^\d+$/.test(s) && signals[Number(s) - 1]) return signals[Number(s) - 1].id;
    return s;
  });
  return { action, evidence: [...new Set(ev)], reason: String(j.reason || "").slice(0, 200) };
}

// ------------------------------------------------------------------------------------------- one intent
/**
 * @param g        IncidentGraph
 * @param intent   { id, target, t, reason }
 * @param models   { laya(state, questions) -> { answers, latency_ms } | null, s2?(system, prompt) -> { text, latency_ms } | null }
 * @returns { decision, laya, s2, signals, state, validation, route: "auto"|"analyst", ms }
 */
export async function triage(g, intent, models, gate = GATE_DEFAULTS) {
  const target = intent.target, kind = entityKind(target), dir = g.dir;
  const signals = gatherEvidence(g, target);
  if (!signals.length) return null;
  const state = stateText(g, target, signals);
  const questions = questionsFor(kind, signals, dir.domain);
  let ms = 0;
  const ctx = { signals, eventIds: new Set(g.events.keys()), entities: new Set(g.entities().map((n) => n.id)), dir };

  const r1 = await models.laya(state, questions);
  let laya = null, reasons, decision, route, s2 = null;
  if (r1) {
    ms += r1.latency_ms || 0;
    const v = r1.answers.verdict, h = r1.answers.hostile;
    const action = v.choice, p = v.probabilities[action];
    laya = { action, p, hostile: h.noul, probabilities: v.probabilities, recorded: !!r1.recorded };
    reasons = holdReasons({ kind, action, p, hostile: h.noul, target, dir }, gate);
  } else {
    reasons = ["System 1 is not loaded and this situation was not recorded"];
  }
  if (laya) {
    decision = makeDecision({ id: intent.id, t: intent.t, target, action: laya.action, confidence: laya.p, signals, decidedBy: "Laya", dir, holdReasons: reasons });
  } else {
    decision = makeDecision({ id: intent.id, t: intent.t, target, action: "ESCALATE_TO_HUMAN", confidence: 0, signals, decidedBy: "none", dir, holdReasons: reasons });
  }
  let validation = validateDecision(decision, ctx);
  if (!validation.ok) decision.hold_reasons = [...decision.hold_reasons, ...validation.errors.map((e) => "validator: " + e)], decision.requires_human = true;

  // System 2 gets a turn only when the doubt is about the judgement (unsure, disagreement, failed validation),
  // not when the action is simply too big to automate: those go to a person whoever proposes them.
  const judgement = decision.hold_reasons.some((x) => /unsure|disagrees|validator|not loaded/.test(x));
  if (decision.requires_human && judgement && models.s2) {
    const prompt = s2Prompt({ target, kind, state, signals, laya, domain: dir.domain });
    const r2 = await models.s2(S2_SYSTEM, prompt);
    if (r2) {
      ms += r2.latency_ms || 0;
      try {
        const p = parseS2(r2.text, kind, signals);
        const cite = p.evidence.map((sid) => { const s = signals.find((x) => x.id === sid); return s ? { signal: s.id, text: s.text, strength: s.strength, refs: s.refs } : { signal: sid, text: "(not found)", refs: [] }; });
        const blastHold = [];
        if (ACTIONS[p.action] && !ACTIONS[p.action].reversible) blastHold.push(`${p.action} cannot be undone`);
        if (ACTIONS[p.action] && blastOf(p.action, target, dir) === "high") blastHold.push(`${p.action} on ${target} has a high blast radius`);
        if (p.action === "ESCALATE_TO_HUMAN") blastHold.push("System 2 escalated");
        const d2 = makeDecision({ id: intent.id, t: intent.t, target, action: ACTIONS[p.action] ? p.action : "ESCALATE_TO_HUMAN", confidence: laya ? laya.probabilities[p.action] ?? 0 : 0, signals, cite: cite.length ? cite : undefined, decidedBy: "System 2", dir, holdReasons: blastHold });
        d2.decision = p.action; // keep what it actually said, so an invented action is visible and rejected
        d2.reason = p.reason;
        const v2 = validateDecision(d2, ctx);
        s2 = { raw: r2.text, parsed: p, validation: v2, model: r2.model };
        if (v2.ok) { decision = { ...d2, laya_proposal: laya?.action, laya_hold: reasons }; validation = v2; }
        else { decision.hold_reasons = [...decision.hold_reasons, "System 2's answer was rejected: " + v2.errors[0]]; }
      } catch (e) {
        s2 = { raw: r2.text, error: String(e.message || e) };
        decision.hold_reasons = [...decision.hold_reasons, "System 2's answer was rejected: " + s2.error];
      }
    }
  }
  route = decision.requires_human ? "analyst" : "auto";
  return { decision, laya, s2, signals, state, questions, validation, route, ms };
}
