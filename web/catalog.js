// The closed action set and the typed-decision schema. Nothing outside this file can invent an action: Laya picks
// from these options, System 2's reply is checked against them, and the validator rejects anything else.

export const KINDS = { ip: "address", user: "user account", sp: "service principal (app)" };

/**
 * reversible: can be undone in one click with no lasting damage (unblock, re-enable, re-assign).
 * contain:    takes access away from someone (counts as containment, needs strong evidence).
 * blast:      "low" | "medium" | "high" | fn(entity, dir) for actions whose impact depends on the target.
 */
export const ACTIONS = {
  NO_ACTION: { label: "No action", contain: false, reversible: true, blast: "low", desc: "Record the assessment and do nothing." },
  MONITOR: { label: "Monitor", contain: false, reversible: true, blast: "low", desc: "Raise watch level: alert on the next unusual event from this target." },
  BLOCK_IP: { label: "Block address", contain: true, reversible: true, desc: "Conditional Access named-location block for this address.",
    blast: (e, dir) => (dir.ips[e.name]?.known ? "high" : "low") },
  REQUIRE_MFA: { label: "Require MFA", contain: true, reversible: true, blast: "low", desc: "Remove any MFA exclusion; the next sign-in must pass MFA." },
  REVOKE_SESSIONS: { label: "Revoke sessions", contain: true, reversible: true, blast: "low", desc: "Sign the account out everywhere (refresh tokens revoked)." },
  DISABLE_ACCOUNT: { label: "Disable account", contain: true, reversible: true, desc: "Block sign-in for the account until re-enabled.",
    blast: (e, dir) => (dir.users[e.name]?.admin ? "high" : "medium") },
  ISOLATE_SERVICE_PRINCIPAL: { label: "Isolate app", contain: true, reversible: true, desc: "Disable the service principal: no tokens are issued to it until re-enabled.",
    blast: (e, dir) => (dir.sps[e.name]?.prod ? "medium" : "low") },
  ROTATE_SECRET: { label: "Rotate secret", contain: true, reversible: false, blast: "medium", desc: "Replace the app's client secret. The old secret is gone for good and the real app must be redeployed." },
  ESCALATE_TO_HUMAN: { label: "Escalate", contain: false, reversible: true, blast: "low", desc: "No automatic action; an analyst decides." },
};

/** The options Laya is asked to choose from, per target kind (ESCALATE is the gate's job, not Laya's). */
export const OPTIONS = {
  ip: ["NO_ACTION", "MONITOR", "BLOCK_IP"],
  user: ["NO_ACTION", "MONITOR", "REQUIRE_MFA", "REVOKE_SESSIONS", "DISABLE_ACCOUNT"],
  sp: ["NO_ACTION", "MONITOR", "ROTATE_SECRET", "ISOLATE_SERVICE_PRINCIPAL"],
};
/** Everything a decision may say for a kind (System 2 and the analyst may also escalate). */
export const ALLOWED = Object.fromEntries(Object.entries(OPTIONS).map(([k, v]) => [k, [...v, "ESCALATE_TO_HUMAN"]]));

/** The best response per kind when the target is attacker-controlled (used by the simulated analyst and grading). */
export const CONTAIN_BEST = { ip: "BLOCK_IP", user: "DISABLE_ACCOUNT", sp: "ISOLATE_SERVICE_PRINCIPAL" };

export const entityKind = (id) => id.split(":")[0];
export const entityName = (id) => id.slice(id.indexOf(":") + 1);

export function blastOf(action, entityId, dir) {
  const a = ACTIONS[action];
  if (!a) return "high";
  return typeof a.blast === "function" ? a.blast({ kind: entityKind(entityId), name: entityName(entityId) }, dir) : a.blast;
}

/** The JSON schema of a typed decision (shown on the page; the validator below enforces it and more). */
export const DECISION_SCHEMA = {
  type: "object",
  required: ["decision", "target", "confidence", "evidence", "mitre", "reversible", "requires_human"],
  properties: {
    decision: { enum: Object.keys(ACTIONS) },
    target: { type: "string", pattern: "^(ip|user|sp):.+" },
    confidence: { type: "number", minimum: 0, maximum: 1 },
    evidence: { type: "array", minItems: 1, items: { type: "object", required: ["signal", "refs"], properties: { signal: { type: "string" }, refs: { type: "array", minItems: 1 } } } },
    mitre: { type: "array", items: { type: "string", pattern: "^T\\d{4}(\\.\\d{3})?$" } },
    reversible: { type: "boolean" },
    requires_human: { type: "boolean" },
  },
};

/**
 * Validate a typed decision against the schema AND against what the worker actually found.
 * @param d        the decision
 * @param ctx      { signals: [{ id, strength, refs }], eventIds: Set, entities: Set, dir }
 * @returns { ok, errors: [string] }
 */
export function validateDecision(d, ctx) {
  const errors = [];
  const req = DECISION_SCHEMA.required;
  for (const k of req) if (d?.[k] === undefined) errors.push(`missing field "${k}"`);
  if (errors.length) return { ok: false, errors };
  const kind = entityKind(String(d.target));
  if (!ALLOWED[kind]) errors.push(`target "${d.target}" is not an address, user or app`);
  else if (!ALLOWED[kind].includes(d.decision)) errors.push(`"${d.decision}" is not an allowed action for a ${KINDS[kind]}`);
  if (ctx.entities && !ctx.entities.has(d.target)) errors.push(`target "${d.target}" is not in the incident graph`);
  if (typeof d.confidence !== "number" || !(d.confidence >= 0 && d.confidence <= 1)) errors.push("confidence must be a number in [0, 1]");
  if (!Array.isArray(d.evidence) || d.evidence.length === 0) errors.push("no evidence: a decision must cite at least one signal");
  const known = new Map((ctx.signals || []).map((s) => [s.id, s]));
  for (const e of d.evidence || []) {
    if (!known.has(e.signal)) { errors.push(`evidence "${e.signal}" was not found by the worker (invented evidence)`); continue; }
    if (!Array.isArray(e.refs) || !e.refs.length) errors.push(`evidence "${e.signal}" cites no log events`);
    for (const r of e.refs || []) if (ctx.eventIds && !ctx.eventIds.has(r)) errors.push(`evidence "${e.signal}" cites unknown event ${r}`);
  }
  for (const t of d.mitre || []) if (!/^T\d{4}(\.\d{3})?$/.test(t)) errors.push(`"${t}" is not a MITRE ATT&CK technique id`);
  const a = ACTIONS[d.decision];
  if (a?.contain && !(d.evidence || []).some((e) => known.get(e.signal)?.strength === "strong")) errors.push(`${d.decision} takes access away, so it needs at least one strong signal`);
  if (a) {
    if (d.reversible !== a.reversible) errors.push(`reversible must be ${a.reversible} for ${d.decision}`);
    const blast = blastOf(d.decision, String(d.target), ctx.dir || { ips: {}, users: {}, sps: {} });
    if ((!a.reversible || blast === "high") && d.requires_human !== true) errors.push(`${d.decision} on this target is ${a.reversible ? "high blast radius" : "irreversible"}, so requires_human must be true`);
  }
  return { ok: errors.length === 0, errors };
}

/** A short fingerprint of a signal set, so the planner does not re-assess a target when nothing new was found. */
export const fingerprint = (signals) => signals.map((s) => s.id + ":" + s.refs.join(",")).sort().join("|");
