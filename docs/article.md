# Attackers Gave Their Agents a Knowledge Graph. So Did We.

![ARTEX vs layaVsArtex](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/00-hero.png)

*A browser demo of a defensive triage loop where every decision is typed, bounded and backed by evidence. Inspired by Microsoft Threat Intelligence's November 2026 write-up on ARTEX.*

Live demo: https://vishalmysore.github.io/layaVsArtex/ · Code: https://github.com/vishalmysore/layaVsArtex

![The demo at a glance](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/01-overview.png)

> **Disclaimer.** This is an educational project and a research demo, not a security product. It runs on synthetic data only, contains no attack tooling, is not connected to any real tenant, and is not affiliated with or endorsed by Microsoft or ConvAI Innovations. Do not use it to make real security decisions.
>
> **About the model.** The decision model here is Laya, a 421M-parameter typed-decision encoder built by [ConvAI Innovations](https://huggingface.co/convaiinnovations/laya-typed-decisions) ([source](https://github.com/NandhaKishorM/laya), Apache-2.0), on top of ModernBERT-large by Answer.AI and LightOn. It is small enough to run in a browser tab. The demo runs a browser build of an earlier Laya checkpoint; Laya itself has been updated since, and the browser build has not caught up yet, so the confidence numbers here describe that older build, not the current model. Nothing in the design depends on one checkpoint: a newer Laya build, a larger encoder fine-tuned on security triage, or a larger LLM constrained to the same schema plugs into the same loop, with the gate threshold re-tuned to its probabilities. The validator, the closed action set and the reversibility rules stay the same whichever model sits in the middle.

## The problem

In late November 2026 Microsoft published a write-up on ARTEX, an open-source "AI penetration testing" framework that state-backed and criminal groups now use in real intrusions. ARTEX brings no new attack technique. What makes it dangerous is how it is organised:

- a **planner** agent reads a **knowledge graph** of everything found so far and issues short instructions called **intents**;
- **worker** agents pick up the intents, run real tools, and write new assets and confirmed weaknesses back to the graph;
- every write wakes the planner again, so the attack keeps adapting without a human in the loop.

The result is speed. Microsoft reports password spraying that peaked at about 2,900 failed sign-ins a minute, privileged access less than three hours after first targeting, and one case where an agent went from a client secret found on GitHub to reading Azure Key Vault in five minutes.

A security team cannot answer that by hand. The obvious answer is "put an AI agent on triage too". But nobody wants a chatbot that writes "this looks suspicious, consider isolating the account" and then does something nobody can audit. A defender needs to know **what was decided, on what evidence, how sure the system was, and whether the action can be undone**.

## The idea

Use the attacker's own architecture, pointed the other way, and make every decision a **typed decision**:

| ARTEX (attacker) | layaVsArtex (defender) |
|---|---|
| Goal: get to the secrets | Goal: contain any identity or address showing ARTEX-style behaviour, without disrupting legitimate work |
| Planner reads the asset graph, issues intents | Planner reads the incident graph, issues "assess X" for every account, app or address that changed |
| Workers run tools, write findings back | Workers count the evidence in the logs, a small model picks one action from a closed list, the decision is written back to the graph |
| Each write wakes the planner | Each containment wakes the planner for everything linked to the contained node |
| Reporter writes the proof of concept | The incident report is built from the decisions, each linked to its log events |

A typed decision is a small JSON object with fixed fields: the action (from a closed list), the target, a confidence, the evidence (each item pointing at real log events), the MITRE ATT&CK techniques, whether the action is reversible, its blast radius, and whether a person must approve it.

The rules around it are what make it trustworthy:

1. **Closed action set.** The model chooses among NO_ACTION, MONITOR, BLOCK_IP, REQUIRE_MFA, REVOKE_SESSIONS, DISABLE_ACCOUNT, ROTATE_SECRET and ISOLATE_SERVICE_PRINCIPAL. It cannot invent "delete the tenant".
2. **No evidence, no decision.** A validator rejects any decision without evidence, with evidence the workers never found, or citing log events that do not exist.
3. **Containment needs a strong signal.** Taking access away requires at least one strong signal (a spray, Graph enumeration, a code search for secrets, a vault read from a new address, a self-assigned role). Weak signals such as user agents never suffice on their own; Microsoft itself calls them weak because attackers change them.
4. **Reversibility gating.** Reversible, low or medium impact actions run automatically. Irreversible ones (rotating a production secret) and high-impact ones (blocking the office network, disabling an admin) always wait for a person.

## How the demo works

Everything runs in the browser tab. The model that makes the decisions is **Laya**, a 421M-parameter typed-decision encoder built by ConvAI Innovations on ModernBERT-large running through ONNX Runtime Web on WebGPU. It does not write text. It answers typed questions: a choice among options, or a yes/no. For each intent it is asked two:

- **Which response should the security team take?** A choice among the allowed actions for that kind of target, each described by the evidence that would justify it.
- **Is an attacker using this target?** A yes/no cross-check. If it disagrees with the chosen action, the decision is held.

The evidence itself is not the model's work. Workers are plain code that count facts in the logs ("21,000 failed sign-ins against 3,100 accounts, peaking at 2,750 a minute") and keep the event ids. The model only weighs evidence; it never produces it.

When Laya is unsure (its top option below a threshold τ) the decision goes to **System 2**, a small LLM (Qwen2.5 1.5B) running in the same tab through WebLLM. Its answer goes through the same validator. Anything still held goes to the analyst.

The attacker is a **scripted replay of synthetic logs**, not tooling. Each attack step succeeds or fails depending on the controls in force at the moment it runs, so the same script plays out differently depending on what the defender decides and how fast. If a spray address is blocked, the script comes back from a fresh address, which is what Microsoft says ARTEX does after containment. Accounts live in `corp.example`, addresses come from the documentation ranges, and the log events use the real Entra error codes (50126 invalid password, 7000215 invalid client secret, 7000222 expired secret, and so on).

There are three scenarios:

1. **Password spray to Global Administrator**: machine-speed spray from hosting addresses, a foothold on a reporting account excluded from MFA, Graph reconnaissance, a code search for client secrets, the app signing in from the attacker's address, Key Vault reads, a new app credential, and the app assigning itself Global Administrator. Without a defender, the attacker is Global Administrator at minute 49.
2. **Leaked secret to Key Vault in five minutes**: a client secret pushed to a public repository is used two minutes later. Without a defender, Global Administrator at minute 9.
3. **Busy Monday, no attacker**: weekend password expiry locks out the office, the build server fails with an expired secret, an admin rotates a secret under a change ticket, people sign in from home and from a hotel. The right answer is to leave all of it alone.

All screenshots below are from the live GitHub Pages site with Laya running in the page.

## Scenario 1: password spray

![Attacker and defender clocks](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/02-artex-race.png)

The two clocks are the point of the demo. The spray bursts themselves land (nobody can stop the first packets), but Laya blocks the first spray address at T+0:00:02, two seconds after the burst arrives, and the second one at T+0:09:02. The foothold sign-in at minute 19 comes from the second address and is blocked by Conditional Access. The script then sprays from a fresh address at minute 23; Laya blocks that address two seconds later, so the follow-up sign-in from it fails too. Graph reconnaissance, the secret hunt, Key Vault and Global Administrator are never reached.

![Incident graph and decision feed](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/04-artex-work.png)

The graph is the defender's shared memory. Addresses on the left, accounts and apps in the middle, tenant resources on the right. Green borders are contained nodes, dashed green edges are attempts that a control blocked, and yellow borders are things put under watch. The red edges show the attacker's real activity for you as the viewer; the defender never sees that colour.

Each card in the feed is one typed decision:

![A typed decision card](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/05-decision-card.png)

`BLOCK_IP` on `203.0.113.19`, decided by Laya, auto-applied two seconds after the event, reversible, low blast radius. The red dot is strong evidence (the spray with its error-code breakdown), the yellow dots are weak evidence (four user agents; a hosting network). Every line cites its log event (`e3`), and the MITRE technique comes from the evidence, not from the model.

The same decision as data, with exactly what Laya read and how it answered:

![Decision JSON](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/06-decision-json.png)

Because every action carries its evidence, the incident report writes itself:

![Incident report](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/07-incident-report.png)

The planner log shows the loop at work: an intent for every identity or address an event touched, and the hunt intents a containment triggers.

![Planner log](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/08-planner.png)

And the raw log stream, with blocked attempts struck through:

![Log stream](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/09-log.png)

## Scenario 2: leaked secret, minutes not hours

![Leaked-secret clocks](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/10-leaked-race.png)

At T+0 the secret-scanning alert arrives. Laya proposes ROTATE_SECRET, the textbook answer while nobody has used the secret yet. Rotation is irreversible (the real app breaks until it is redeployed), so the gate holds it for the analyst. Two minutes later the app signs in from a hosting address. Now Laya's choice is ISOLATE_SERVICE_PRINCIPAL, which is reversible, so it runs at T+0:02:02. The attacker's next step, Graph reconnaissance, fails with "application disabled". Without a defender this attacker is Global Administrator at minute 9.

![Leaked-secret graph and feed](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/11-leaked-work.png)

![The isolate decision](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/11b-leaked-isolate-card.png)

Note the confidence: p = 0.40. On the older browser build of Laya used here, the probabilities are compressed; a right answer among four options typically reads 0.3 to 0.65. That is why the default threshold is 0.30, and why the safety of the system does not rest on that number alone. The cross-check, the validator and the reversibility rules are what stop a bad call.

## Scenario 3: a busy Monday with no attacker

![Quiet Monday](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/12-quiet-work.png)

This is where an automated defender usually embarrasses itself. Sixty-two people locked out from the office network in thirty minutes looks like a spray to a naive rule. Laya did in fact propose blocking the office:

![The office block that never happened](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/13-office-held.png)

It never ran. Blocking a known company network is high blast radius, so a person must approve it, and the validator also rejected it: the only evidence is benign (nine failures a minute at most, from the registered office network). System 2 then proposed the same block and was rejected for the same reason. The analyst put the address under MONITOR instead.

The other wrong proposal of the day is even more instructive. The build server failing with error 7000222 (expired secret) got an ISOLATE proposal from Laya at p = 0.39. System 2 was asked, agreed, and cited evidence ids it made up from the text:

![System 2 caught inventing evidence](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/13b-s2-rejected.png)

The validator rejected every invented id and the containment, because the worker had found no strong signal. This is the whole argument for typed decisions in one screenshot: a free-text agent would have written a confident paragraph and isolated the deployment pipeline.

## The numbers

![Scorecard](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/14-scorecard.png)

With the default settings (τ = 0.30, analyst answers in 30 minutes, System 2 on), measured with the live models:

- **Laya's proposals matched the ground truth on 37 of 39 decisions.** The two misses were the office block and the build-server isolation above, and neither ran.
- **Final decisions: 39 of 39 correct, 0 legitimate identities contained, 0 legitimate log events blocked.**
- **Password spray:** privileged access prevented; contained at T+0:23:02; 13 decisions by Laya, 2 by System 2, none needed the analyst.
- **Leaked secret:** privileged access prevented; contained at T+0:02:02 (Global Administrator at minute 9 without a defender).
- Laya takes about 1 to 2 seconds per decision (two typed questions, int4 on WebGPU, laptop integrated GPU). System 2 takes 12 to 35 seconds per call on the same machine, which is why it only sees the held cases.

The comparison with a human-only SOC is the interesting part. Every decision waits for the analyst, who in this simulation always knows the right answer:

| | Password spray | Leaked secret |
|---|---|---|
| No defender | Global Admin at 0:49 | Global Admin at 0:09 |
| Analyst only, answers in 10 min | prevented, contained at 0:19 | **Global Admin at 0:09** |
| Analyst only, answers in 30 min | prevented, contained at 0:39 | **Global Admin at 0:09** |
| Analyst only, answers in 60 min | **Global Admin at 0:49** | **Global Admin at 0:09** |
| Laya loop (τ 0.20 to 0.40), any analyst | prevented, contained at 0:23 | prevented, contained at 0:02 |

Against a slow-moving chain, a fast human team can keep up. Against the five-minute secret-to-vault path Microsoft describes, no human queue wins: the attacker is done before the first analyst opens the ticket.

I also replayed all three scenarios at every setting the page offers (18 thresholds × 4 analyst speeds × System 2 on or off, 432 runs). In all of them there were **zero false containments and zero legitimate events blocked**. Raising τ only moves decisions from Laya to the analyst: from τ = 0.6 up, Laya acts on almost nothing and the leaked-secret attack always reaches Global Administrator.

## You can try to break the schema

![Schema playground](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/15-schema.png)

The bottom of the page has a playground. Take a valid decision and remove the evidence, invent an action, invent evidence, cite only weak signals, mark an irreversible action as automatic, or try to block the office. Each one is rejected with the reason.

## Where this is useful

- **SOC automation that auditors can accept.** Every automatic action has a "why" attached, pointing to log lines. The report is a by-product, not a write-up after the fact.
- **Speed where it matters, people where it counts.** Reversible containment (block an address, disable an app) can happen in seconds; anything that cannot be undone still goes to a person, with the evidence ready.
- **Small models in a high-stakes loop.** A 421M encoder is not smart enough to be trusted with free text here. Bounded to a closed choice, with code producing the evidence and a schema checking the output, it is fast and good enough to be useful. The same pattern fits fraud holds, access reviews or change approvals.
- **Testing your own playbooks.** The replay engine makes "what if the analyst takes an hour?" or "what if we only automate above 0.6?" a slider instead of a tabletop exercise.

## Limits

- The data is synthetic and the scenarios are small (39 decisions at default settings). The numbers show the mechanism, not production accuracy.
- The simulated analyst always knows the right answer, which flatters the human-only rows; real triage is slower and noisier.
- The demo runs a browser build of an earlier Laya checkpoint. On that build the probabilities are compressed, so the threshold had to be set close to chance and the safety comes from the validator and the gating rules. Laya has been updated since; a newer build, or a decision model fine-tuned on security decisions, drops into the same loop with the threshold re-tuned.
- The workers' strong and weak rules are hand-written. A real deployment would build them from the detections it already trusts (Entra ID Protection, Defender alerts) rather than from scratch.
- Nothing is wired to a real tenant. Applying the actions through Microsoft Graph would be the next step, with the same validator in front of it.

## Try it

Open https://vishalmysore.github.io/layaVsArtex/ and press Play. No download is needed to start: the replays use answers recorded from the same models in a browser. Load System 1 (about 280 MB, cached by your browser) to run Laya live, and System 2 (about 1.6 GB) if your browser has WebGPU. Move the τ slider and the analyst speed and watch the clocks change.

Code, tests and the scripts that recorded the answers and captured these screenshots: https://github.com/vishalmysore/layaVsArtex

*Inspired by Microsoft Threat Intelligence, "What defenders need to know about ARTEX" (Microsoft Security Blog, 25 November 2026). Laya typed-decisions model by ConvAI Innovations (Apache-2.0), browser build via layaForWeb; System 2 via WebLLM. Educational project: everything in the demo is synthetic, and it is not affiliated with Microsoft or ConvAI Innovations.*
