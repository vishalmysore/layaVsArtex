# ARTEX Deep Dive: How an Agentic Attack Loop Works, and How to Build a Typed-Decision Loop That Keeps Up

![The defender's loop running against a password-spray chain, one decision at a time](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/deep-01-loop.gif)

ARTEX does not use new attack techniques. What it changes is the loop around them: a planner that reads a knowledge graph, workers that act, and graph writes that wake the planner again, with no human waiting in the middle. This article looks at that loop in technical detail, then walks through a defender built the same way: an event-driven planner over an incident graph, evidence workers written as plain code, a 421M-parameter decision model choosing from a closed set of actions, a confidence gate, a schema validator, and a small LLM that only sees the cases the model was unsure about.

Every animation below was recorded from the live demo, which runs entirely in the browser on synthetic logs.

*Educational project on synthetic data. Facts about ARTEX come from Microsoft Threat Intelligence, "What defenders need to know about ARTEX" (Microsoft Security Blog, 25 November 2026). Not affiliated with Microsoft or ConvAI Innovations, and no attack tooling is included. The decision model, Laya, is built by [ConvAI Innovations](https://huggingface.co/convaiinnovations/laya-typed-decisions).*

Live demo: https://vishalmysore.github.io/layaVsArtex/ · Code: https://github.com/vishalmysore/layaVsArtex

## 1. The attacker's loop

Microsoft describes ARTEX as a Go backend that coordinates several LLM agents, with a web UI and a PostgreSQL store:

| Component | Job |
|---|---|
| Goals model | Turns the operator's scope into objectives that can be checked |
| Knowledge graph | Everything found so far: hosts, accounts, secrets, weaknesses, and how they connect |
| Planner agent | Reads the graph and issues short instructions called **intents** |
| Worker agents | Carry out intents with a real shell and ordinary tools (nmap, curl, a headless browser, python, plus whatever the operator adds) and write findings back to the graph |
| The loop | Every graph write wakes the planner, which picks the next step, until the goals are met or a limit is reached |
| Reporter | Writes up confirmed findings |

Two properties matter most for defenders.

1. **It is event-driven, not scripted.** The next step depends on what the last step wrote to the graph. A blocked path is simply a new fact, and the planner routes around it. Microsoft notes that the agents try again through a new path after containment.
2. **It does not tire or stall.** The framework can run on any model and switch to another model or API key when one is rate-limited. Microsoft counted more than 151,000 failed sign-ins in one Storm-0940 campaign, peaking near 2,900 a minute, and one case that went from a GitHub secret search to Azure Key Vault in five minutes.

A defence that puts a person between every alert and every action is a queue, and a queue loses to that loop on timing alone. The rest of this article builds a defender with the same shape: a graph, a planner, workers, and a loop. The difference is that the defender's one model call is the most constrained part of the system.

| ARTEX | The defender |
|---|---|
| Knowledge graph of the target | Incident graph of the logs |
| Planner issues intents | Planner issues one intent per changed address, account or app |
| Workers run tools | Evidence workers count facts in the logs (plain code) |
| LLM decides freely | Laya picks one action from a closed list, plus a yes/no cross-check |
| No guardrail | Gate, validator, System 2 and an analyst |
| Graph write wakes the planner | A containment wakes the planner for everything linked to it (the hunt) |

## 2. Modelling the attacker as a reactive script

The demo cannot run a real agent, so each scenario is a small reactive script. Each step fires at a fixed minute (`at`), after other steps succeed (`after.anyOf`), or after a step is **blocked** (`onBlocked`). That last trigger is what makes the attacker come back with a new address after a block, as ARTEX does:

```js
{ id: "a4",  type: "signin", at: 19, user: "svc.reports", ip: "203.0.113.19", mfa: "none" },
// a4 blocked? spray again from a fresh address, then retry the sign-in
{ id: "a4b", type: "spray",  onBlocked: { id: "a4", min: 4 }, ip: "203.0.113.44", fails: 4100, accounts: 900 },
{ id: "a4c", type: "signin", after: { anyOf: ["a4b"], min: 5 }, user: "svc.reports", ip: "203.0.113.44" },
// whichever sign-in worked, map the tenant from that address
{ id: "a5",  type: "graph_burst", after: { anyOf: ["a4", "a4c"], min: 3 }, principal: "user:svc.reports", ipOf: ["a4", "a4c"] },
```

Nothing about the outcome is precomputed. When a step runs, the engine checks it against the controls in force **at that simulated minute** (blocked addresses, disabled accounts, revoked sessions, rotated secrets). A blocked step still produces a log event, marked as blocked, and that event can trigger an `onBlocked` retry. So the attacker's path is decided by what the defender did and when.

The attacker chips at the top of the animation show this: green, struck-through steps were blocked; red ones succeeded.

![The leaked-secret race, played at slow speed](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/deep-02-leak.gif)

## 3. The log stream

The defender never sees the script. It sees what a SIEM would see: sign-in logs, service-principal sign-ins, audit logs, Key Vault diagnostics and GitHub secret-scanning alerts, each with an event id. Blocked attempts appear struck through, with the reason (for example Conditional Access error 53003).

![The log stream filling up during the password-spray chain](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/deep-03-logstream.gif)

Each event is written into the **incident graph** as nodes (address, account, app, resource) and edges (`signed in from`, `contains secret of`, `read secrets from`, `blocked sign-in`). The graph is the defender's whole memory. Every later step works from it, never from the raw script.

## 4. The planner: intents, dedupe, a busy clock and the hunt

Every new event touches one or more entities, and the planner issues one intent per entity, much like ARTEX's planner issues intents for its workers:

```js
enqueue(target, t, reason) {
  if (this.isContained(target) || this.pendingTargets.has(target)) return;
  this.pendingTargets.add(target);
  this.intents.push({ id: `d${++this.nIntent}`, target, t, reason });
}
```

Three details keep it fast and honest.

**Fingerprint dedupe.** Before triage, the planner gathers the evidence for the target and fingerprints it. If nothing changed since the last decision, the intent is dropped, so a busy address does not cost a model call per log line.

```js
const sig = gatherEvidence(this.g, it.target);
const fp = fingerprint(sig.map((s) => ({ ...s, refs: [] })));
if (!sig.length || this.lastFp.get(it.target) === fp) continue;   // nothing new to judge
```

**A busy clock.** The defender handles one intent at a time, and each decision takes as long as the models really took in the browser. A decision lands at `max(event time, previous decision) + latency`, and controls only apply from that moment. Speed is measured, not assumed.

```js
it.t = Math.max(it.t, this.t, this.busy);
const r = await triage(this.g, it, models, this.o);
const tDec = it.t + r.ms / 60000;   // model latency in simulated minutes
this.busy = tDec;
```

**The hunt.** When something is contained, every address, account or app linked to it in the graph gets a fresh intent. This is the defender's version of "a graph write wakes the planner": it goes looking for the rest of the intrusion instead of waiting for the next alert.

![The planner log: intents, applied actions and holds](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/deep-04-planner.gif)

## 5. Evidence workers: facts, not opinions

ARTEX's workers run tools; the defender's workers count. `gatherEvidence(graph, target)` is plain code that turns the graph into a list of **signals**, each with a strength and the event ids it came from:

```js
if (s.fails >= 1000 || s.accounts >= 300)
  add("password_spray", "strong",
      `${fmt(s.fails)} failed sign-ins against ${fmt(s.accounts)} accounts from this address, peaking at ${fmt(s.peak)} a minute`,
      s.ok.map((e) => e.id), ["T1110.003"]);
if (!known && s.ua.size >= 3)
  add("user_agent_rotation", "weak", `${s.ua.size} different user agents (weak on its own)`, s.ok.map((e) => e.id));
if (known) add("known_network", "benign", `this is ${ipLabel(dir, name)}`, ...);
```

| Strength | Meaning | Examples |
|---|---|---|
| strong | an attack pattern on its own | password spray, sign-in from a spray address, a secret read from a new address, a role self-assigned without a ticket |
| weak | suspicious but easy to fake or explain | rotating user agents, an unknown hosting network |
| benign | points to normal activity | the registered office network, a change under an approved ticket |

The model never invents a fact. It only weighs the facts the workers found. That split is what makes the decision checkable afterwards.

![Every decision card in the password-spray chain](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/deep-05-cards.gif)

## 6. Laya: two typed questions

Laya is a 421M-parameter encoder built on ModernBERT-large by ConvAI Innovations. The demo runs a browser build of an earlier Laya checkpoint (int4 ONNX on WebGPU). Laya itself has been updated since, and the browser build has not caught up yet. It answers typed questions instead of generating text. For each intent it gets the state (the evidence written as plain sentences) and two questions:

```js
verdict: {
  type: "choice",
  instructions: `Which response should the security team take for this ${KINDS[kind]}?`,
  criteria: { NO_ACTION: "...", MONITOR: "...", BLOCK_IP: "password spraying: thousands of failed sign-ins ..." },
},
hostile: { type: "noul", instructions: `An attacker is using this ${KINDS[kind]}` },
```

The `choice` answer returns one action from the closed list with a probability for every option. The `noul` answer is an independent yes/no estimate of p(attacker). The option texts describe **evidence**, not intentions ("thousands of failed sign-ins against many accounts"), because Laya matches the state against them. Wording matters a lot: changing one option text can move a decision.

The action set depends on what the target is:

```
address:  NO_ACTION · MONITOR · BLOCK_IP
account:  NO_ACTION · MONITOR · REQUIRE_MFA · REVOKE_SESSIONS · DISABLE_ACCOUNT
app:      NO_ACTION · MONITOR · ROTATE_SECRET · ISOLATE_SERVICE_PRINCIPAL
```

`ESCALATE_TO_HUMAN` is deliberately not on Laya's list. Only System 2 and the analyst can use it.

Click any decision card in the demo to see the whole record: the typed decision, the exact text Laya read, the questions, its probabilities and the validator's verdict.

![Anatomy of one decision: from typed decision to Laya's answers and the validator](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/deep-06-anatomy.gif)

## 7. The gate

A proposal runs automatically only when the gate finds no reason to hold it:

```js
if (p < gate.tau)                          r.push(`Laya is unsure: p(${action}) = ${p.toFixed(2)} < ${gate.tau}`);
if (a.contain && hostile < gate.hostileLo) r.push(`cross-check disagrees: p(attacker) = ${hostile.toFixed(2)} for a containing action`);
if (!a.contain && hostile > gate.hostileHi) r.push(`cross-check disagrees: p(attacker) = ${hostile.toFixed(2)} but the action is ${action}`);
if (!a.reversible)                         r.push(`${action} cannot be undone`);
if (blastOf(action, target, dir) === "high") r.push(`${action} on ${target} has a high blast radius`);
```

| Parameter | Default | Why |
|---|---|---|
| τ | 0.30 | on the browser build used here, probabilities are compressed (a right answer among 3 to 5 options reads 0.3 to 0.65), so τ sits just above chance |
| hostileLo | 0.35 | containing something the cross-check thinks is innocent is a disagreement |
| hostileHi | 0.75 | leaving alone something the cross-check thinks is hostile is a disagreement |
| irreversible | always held | rotating a secret or disabling an account cannot be undone automatically |
| high blast radius | always held | blocking a company network or isolating a shared app affects many people |

τ alone is a weak safeguard with probabilities this compressed. Wrong containments are stopped by the cross-check, the validator and the blast-radius rule together, not by one number.

The gate decides who wins the race. With System 2 off and the analyst at 30 minutes, here is the five-minute leaked-secret attack as τ rises and Laya is allowed to act on less and less:

![Raising the gate threshold until a human-only team loses](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/deep-07-gate.gif)

| Gate τ | Leaked secret, System 2 off, analyst 30 min |
|---|---|
| 0.30 | prevented, contained at 0:02 |
| 0.40 | prevented, contained at 0:02 |
| 0.50 | prevented, contained at 0:05 |
| 0.60 | **Global Admin at 0:09**; contained at 0:30, too late |
| 0.80 | **Global Admin at 0:09** |
| never | **Global Admin at 0:09** |

From τ = 0.6 up, Laya acts on almost nothing on its own, every decision waits for the analyst, and the attacker finishes first. The threshold is not a safety dial to turn up "just in case": a higher τ moves work to the queue, and the queue is what loses.

## 8. The validator: the schema is the guardrail

Every decision passes through the same validator before anything runs, whoever proposed it: Laya, System 2 or a person.

```js
if (!ALLOWED[kind].includes(d.decision))           errors.push(`"${d.decision}" is not an allowed action for a ${KINDS[kind]}`);
if (!Array.isArray(d.evidence) || !d.evidence.length) errors.push("no evidence: a decision must cite at least one signal");
for (const e of d.evidence) {
  if (!known.has(e.signal)) errors.push(`evidence "${e.signal}" was not found by the worker (invented evidence)`);
  for (const r of e.refs) if (!ctx.eventIds.has(r)) errors.push(`evidence "${e.signal}" cites unknown event ${r}`);
}
if (a.contain && !d.evidence.some((e) => known.get(e.signal)?.strength === "strong"))
  errors.push(`${d.decision} takes access away, so it needs at least one strong signal`);
if ((!a.reversible || blast === "high") && d.requires_human !== true)
  errors.push(`${d.decision} on this target is ... so requires_human must be true`);
```

The demo's playground lets you try to break it. Each preset below is an attack on the schema: no evidence, an invented action, invented evidence, weak evidence only, an irreversible action marked automatic, and blocking the office network.

![Six ways to break a decision, six rejections](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/deep-08-validator.gif)

In testing, this is the check that caught the small LLM citing evidence ids that did not exist. A free-text model can write any reason it likes. The validator only accepts signals the workers actually found and events that actually exist.

## 9. System 2: only for judgement calls

A held proposal goes to System 2, Qwen2.5-1.5B running in the browser through WebLLM, but **only** when the doubt is about judgement: Laya was unsure, its two answers disagreed, or the validator rejected the proposal. A decision that is simply too big to automate goes straight to a person, whoever proposes it.

```js
const judgement = decision.hold_reasons.some((x) => /unsure|disagrees|validator|not loaded/.test(x));
if (decision.requires_human && judgement && models.s2) { /* ask System 2, then validate its answer */ }
```

System 2 gets the same state, the evidence ids, the allowed actions, and Laya's unsure suggestion. It must reply with JSON naming one allowed action and the evidence ids behind it. Its answer is validated exactly like Laya's. If it fails, the case goes to the analyst with the rejection attached.

Latency explains the split. Laya answers in about 1 to 2 seconds per decision on a laptop's integrated GPU. System 2 takes 12 to 35 seconds per call. Sending every decision to the LLM would make the defender slower than the attacker it is racing.

## 10. Making the race reproducible

Model answers are recorded, so anyone can replay the scenarios without downloading a model and get the same result. Each answer is keyed by a hash of exactly what the model saw:

```js
export const layaKey = (state, questions) => hashKey(state + "\u0001" + JSON.stringify(questions));
export const s2Key   = (model, prompt)    => hashKey(model + "\u0001" + prompt);
```

If a scenario, an evidence sentence or an option text changes, the key changes and the old answer no longer applies. A unit test checks that every situation in every scenario has a recorded answer. Load the models in the page and the same replay runs live.

## 11. What the numbers say

With the defaults (τ = 0.30, System 2 on, analyst answering in 30 minutes), on the cloud scenarios:

| | Password spray | Leaked secret |
|---|---|---|
| No defender | Global Admin at 0:49 | Global Admin at 0:09 |
| Analyst only, answers in 10 min | contained at 0:19 | Global Admin at 0:09 |
| Analyst only, answers in 30 min | contained at 0:39 | Global Admin at 0:09 |
| Analyst only, answers in 60 min | Global Admin at 0:49 | Global Admin at 0:09 |
| Typed-decision loop | contained at 0:23 | contained at 0:02 |

Laya's proposals matched the ground truth on 37 of 39 cloud decisions, and the two misses were stopped by the gate and the validator. Across all four tabs, replayed at every combination of gate threshold, analyst speed and System 2 setting, there were no false containments and no legitimate events blocked.

## 12. Where this design is weak

- **The browser build lags behind Laya.** The demo uses a browser conversion of an earlier Laya checkpoint, and on that build the confidence is compressed, so τ sits just above chance and the safety comes from the cross-check, the validator and the blast-radius rule. Laya itself has been updated since; the numbers here describe the older build, not the current model. A newer build, or any other decision model, drops into the same loop, and the gate threshold would need re-tuning against its probabilities.
- **Option wording matters.** Rewording one option can fix one scenario and break another, so every wording change needs every scenario re-checked.
- **The right fix is not always the reversible one.** Revoking sessions does nothing against an attacker who knows the password. Disabling the account is correct, and by design it waits for a person.
- **The attacker is scripted.** A real agent can be more creative than a reactive script. The point of the demo is the defender's loop, not a faithful copy of ARTEX.
- **Synthetic logs are clean.** Real logs need parsing and normalising first. The companion article [ARTEX Attacks at Machine Speed. This Is the Defensive Pipeline That Responds.](https://github.com/vishalmysore/layaVsArtex/blob/main/docs/from-logs-to-decisions.md) covers that part.

## Try it

Open https://vishalmysore.github.io/layaVsArtex/, pick a scenario, and use **Step** to advance the defender one decision at a time. Watch the planner tab while you do. Click any decision card to see what Laya read and how it answered. Then raise the gate to "never", untick System 2, and replay the leaked secret to watch a human-only team lose at minute 9.

*Laya typed-decisions model by ConvAI Innovations (Apache-2.0), built on ModernBERT-large (Answer.AI, LightOn). System 2 via [WebLLM](https://github.com/mlc-ai/web-llm). Educational project, synthetic data only.*
