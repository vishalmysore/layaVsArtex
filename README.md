# layaVsArtex

**Attackers gave their agents a knowledge graph. So did we.**

Live demo: https://vishalmysore.github.io/layaVsArtex/ · Articles: [docs/article.md](docs/article.md), [What is ARTEX and how to stop it](docs/what-is-artex.md), [Preventing cybersecurity incidents using decision models](docs/preventing-incidents-with-decision-models.md), [Simulating an AI agent attack on an insurer](docs/insurance.md), [Simulating a HexStrike AI attack on a VPN gateway](docs/hexstrike.md), [Simulating a PentAGI-style attack: SQL injection to web shell](docs/pentagi.md), [From raw logs to a typed decision](docs/from-logs-to-decisions.md), [ARTEX deep dive: the attack loop and the defender's loop](docs/artex-deep-dive.md), [The database saw the attack: the Live pipeline tab](docs/live-pipeline.md)

> **Disclaimer.** This is an educational project and a research demo, not a security product. It runs on synthetic data only, contains no attack tooling, is not connected to any real tenant, and is not affiliated with or endorsed by Microsoft or ConvAI Innovations. Do not use it to make real security decisions.
>
> **About the model.** The decision model here is Laya, a 421M-parameter typed-decision encoder built by [ConvAI Innovations](https://huggingface.co/convaiinnovations/laya-typed-decisions) ([source](https://github.com/NandhaKishorM/laya), Apache-2.0), on top of ModernBERT-large by Answer.AI and LightOn. It is small enough to run in a browser tab. The demo runs a browser build of an earlier Laya checkpoint; Laya itself has been updated since, and the browser build has not caught up yet, so the confidence numbers here describe that older build, not the current model. Nothing in the design depends on one checkpoint: a newer Laya build, a larger encoder fine-tuned on security triage, or a larger LLM constrained to the same schema plugs into the same loop, with the gate threshold re-tuned to its probabilities. The validator, the closed action set and the reversibility rules stay the same whichever model sits in the middle.

In November 2026 Microsoft described how state-backed and criminal groups use ARTEX, an open-source agentic penetration-testing framework: a planner agent reads a knowledge graph of assets and findings and hands short "intents" to worker agents, the workers act and write what they found back to the graph, and every write wakes the planner again. It adds no new techniques. It is dangerous because it is fast and never stops adapting: password spray peaking at about 2,900 failures a minute, privileged access in under three hours, a leaked client secret turned into Key Vault reads in five minutes.

This project runs the same loop for the defender, in the browser, on synthetic logs:

| ARTEX (attacker) | layaVsArtex (defender) |
|---|---|
| Goals: break the scope into objectives | Goal: contain any identity or address showing ARTEX-style behaviour, without disrupting legitimate work |
| Planner reads the asset graph, issues intents | Planner reads the incident graph, issues one "assess X" intent per identity or address that changed |
| Workers run tools, write findings back | Workers count the evidence in the logs (plain code), the Laya encoder picks one action from a closed list, and the decision is written back to the graph |
| Each graph write wakes the planner | Each containment wakes the planner for everything linked to the contained node (the hunt) |
| Reporter writes the proof of concept | The incident report is built from the decisions, each one linked to its log events |

## Typed decisions

Every triage output is a typed decision, not text:

```json
{
  "decision": "ISOLATE_SERVICE_PRINCIPAL",
  "target": "sp:app-billing-sync",
  "confidence": 0.33,
  "evidence": [
    { "signal": "secret_leaked", "refs": ["e1"], "text": "GitHub secret scanning found this app's client secret in the public repository billing-sync-tools" },
    { "signal": "signin_from_new_address", "refs": ["e3"], "text": "signed in from 203.0.113.90 (a hosting provider); it normally runs only on the company build server" }
  ],
  "mitre": ["T1552.001", "T1078.004"],
  "reversible": true,
  "blast_radius": "medium",
  "requires_human": false
}
```

- **Closed action set.** Laya chooses among NO_ACTION, MONITOR, BLOCK_IP, REQUIRE_MFA, REVOKE_SESSIONS, DISABLE_ACCOUNT, ROTATE_SECRET and ISOLATE_SERVICE_PRINCIPAL (per target kind). It cannot invent "delete the tenant".
- **No evidence, no decision.** The validator rejects a decision with no evidence, evidence the worker never found, or event ids that are not in the graph.
- **Containment needs a strong signal.** Taking access away requires at least one strong signal (a spray, Graph enumeration, secret hunting, a vault read from a new address, a self-assigned role...). Weak signals (user agents, an unknown network) never suffice.
- **Reversibility gating.** Reversible, low or medium blast-radius actions run automatically when Laya is confident and its yes/no cross-check agrees. Irreversible actions (rotating a production secret) and high blast-radius ones (blocking the office network, disabling an admin) always wait for a person.
- **Two systems.** Laya (a 421M encoder, System 1) answers in about a second. When it is unsure, a small in-browser LLM (System 2, WebLLM) may take the decision, and its answer goes through the same validator. Anything still held goes to the analyst.

## Scenarios (all synthetic)

1. **Password spray to Global Administrator**: machine-speed spray from hosting addresses, a foothold on a reporting account excluded from MFA, Graph reconnaissance, a code search for client secrets, the app's secret used from the attacker's address, Key Vault reads, a new app credential, and the app assigning itself Global Administrator. If the spray address is blocked, the agent comes back from a new one.
2. **Leaked secret to Key Vault in five minutes**: a client secret pushed to a public repository is used within two minutes; Global Administrator nine minutes after the leak if nobody acts.
3. **Busy Monday, no attacker**: weekend password expiry locks out the office, the build server fails with an expired secret, an admin rotates a secret under a change ticket, people sign in from home and abroad. The right answer is to leave it all alone.

### Insurance tab (all synthetic)

The page has a second tab where the same loop defends an insurer's policyholder and claims data:

4. **Broker portal to policyholder data**: credential stuffing against the broker portal finds a broker excluded from MFA; the agent walks claim IDs on the claims API (an IDOR), mass-downloads policy documents, signs in as the claims app with a secret from the portal's source map, exports the claims lake and sends it to an external file-sharing site. Without a defender the data leaves at minute 32.
5. **Leaked claims-API key to a policyholder scrape**: the API's secret is pushed to a public repository and the data is out about ten minutes later if nobody acts.
6. **Renewal season, no attacker**: broker lockouts, a broker downloading hundreds of renewal documents, a bad release flooding the API with 404s, the actuarial batch exporting the whole claims lake, and an auditor pulling records under a ticket. The right answer is to leave it alone.

The insurance workers judge data access against each identity's usual volume (a 4,200-document download by a broker who usually takes 25 is strong evidence; 380 renewal documents by a broker who usually takes 450 is not), and the decision model is asked the same typed questions in insurance wording.

Accounts live in `corp.example`; addresses are RFC 5737 documentation ranges; nothing in the repository is a real indicator.

## Run it

```
npm ci
node scripts/prepare_site.mjs
python serve.py 5194      # http://localhost:5194
npm test
```

No model is bundled. System 1 streams from Hugging Face ([`VishalMysore/layaForWebTrained`](https://huggingface.co/VishalMysore/layaForWebTrained), int4 build ~278 MB on WebGPU or int8 on WASM) and System 2 from the MLC model repositories. Until you load them, the page replays answers recorded from the same models (`web/recorded.json`, re-recorded with `python scripts/drive.py record`).

## Files

- `web/scenarios.js`, `web/insurance.js`, `web/domains.js`: attack scripts per tab as steps that succeed or fail against the controls in force when they run
- `web/engine.js`: replay clock, controls, planner, hunt, analyst, scoreboard
- `web/evidence.js`: the workers (evidence signals with event references)
- `web/catalog.js`: action catalog, decision schema, validator
- `web/triage.js`: Laya questions, gate, System 2 prompt and parser
- `web/graph.js`: the incident graph
- `scripts/drive.py`: headless Chrome driver for probing and recording; `scripts/capture_screenshots.py`: article screenshots

## Credits

Inspired by Microsoft Threat Intelligence's write-up "What defenders need to know about ARTEX" (Microsoft Security Blog, 25 November 2026). Laya by ConvAI Innovations (Apache-2.0). See [NOTICE.md](NOTICE.md). This is a defensive research demo: it contains no attack tooling and no real data.
