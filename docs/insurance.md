# Stopping AI Agents From Stealing Policyholder Data: Typed Decisions for Insurers

![The insurance tab](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/ins-01-tab.png)

> **Disclaimer.** This is an educational project. Every insurer, broker, policyholder record, address and ticket in it is synthetic (`insure.example`, documentation IP ranges). It contains no attack tooling, is not connected to any real system, and is not affiliated with or endorsed by Microsoft or ConvAI Innovations. The decision model, Laya, is built by [ConvAI Innovations](https://huggingface.co/convaiinnovations/laya-typed-decisions) (Apache-2.0).

Live demo: https://vishalmysore.github.io/layaVsArtex/?domain=insurance · Code: https://github.com/vishalmysore/layaVsArtex

## The problem

Insurers hold exactly what attackers want: names, addresses, policy details, claim histories and medical notes, for millions of people. Agentic attack frameworks such as ARTEX ([Microsoft's write-up](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/)) make taking it faster than ever. They use no new tricks. They do the old ones at machine speed:

- **credential stuffing** against portals that brokers and agents log into;
- **walking record IDs** on an API (`/claims/1001`, `/claims/1002`, …) to find records that belong to someone else, the classic IDOR flaw;
- **bulk downloads** from a document store using an account that is allowed to read a little, but not that much;
- **secrets left in front-end code** (a JavaScript source map) or in a public repository, used to sign in as a back-end app;
- **exports to an outside file-sharing site.**

Each step looks like normal work in isolation. Brokers download documents. Batch jobs export the claims lake every night. Release bugs cause floods of 404s. The hard part is telling these apart quickly, without locking out the brokers who bring in the business.

## The idea

The project's insurance tab runs the same defensive loop as its cloud tab: a planner reads an incident graph, workers count the evidence, a small decision model picks one action from a closed list, and a validator checks it. What changes is **what the workers look at**. For an insurer, the evidence is about **data access**:

| Signal | Strong when | Benign when |
|---|---|---|
| Claims-API scraping | requests walk claim IDs one by one and return other customers' records | 404s come from the company's own web servers right after a release ticket |
| Bulk export | an identity exports about 10× or more of its usual volume | the volume is in line with what that identity normally does |
| External transfer | data from a store is sent to an outside file-sharing site | – |
| Approved export | – | the export happens under an approval ticket |

"Usual volume" is per identity: a broker who usually takes 25 documents a day downloading 4,200 is a very different event from a broker in renewal season who usually takes about 450 downloading 380. The decision model never sees raw logs. It reads lines like *"exported 4,200 documents from the policy document store in 6 minutes, about 168× its usual volume"* and picks an action: block the address, disable the account, isolate the app, monitor, or do nothing.

The guardrails are the same as everywhere else in the project. The action list is closed, every decision must cite real log events, taking access away needs at least one strong signal, and anything irreversible or high-impact (such as blocking a partner broker's office) waits for review.

## Scenario 1: broker portal to policyholder data

An agent stuffs credentials into the broker portal from hosting addresses and finds a broker, `broker.osei`, on the legacy login that is excluded from MFA. Its plan: scrape the claims API, mass-download policy documents, use a secret from the portal's source map to sign in as the claims app, export the claims lake, and ship it out. **Without a defender, the data leaves the company at minute 32.**

![Broker portal: clocks](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/ins-02-broker-race.png)

With the loop running, the first stuffing address is blocked two seconds after its burst arrives, and the second at minute 7:

![Blocking a credential-stuffing address](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/ins-05-stuffing-card.png)

The sign-in with the broker's guessed password at minute 14 comes from that second address, so Conditional Access blocks it. The agent comes back from a fresh address at minute 18, which is blocked two seconds later, and its next sign-in fails too:

![Blocking the retry address](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/ins-04-retry-card.png)

The scrape, the document download, the app sign-in, the lake export and the exfiltration never happen. The log stream shows the two blocked sign-ins struck through:

![Broker portal: log stream](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/ins-06-broker-log.png)

Meanwhile the ordinary morning carries on. The actuarial batch exports 1.25 million claim records, which is in line with its usual 1.2 million, so the answer is NO_ACTION. An adjuster and an auditor sign in with MFA and are put on watch at most. Nobody legitimate is blocked.

![Broker portal: graph and decisions](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/ins-03-broker-work.png)

## Scenario 2: a leaked API key, ten minutes to theft

The claims API's client secret is pushed to a public samples repository. Three minutes later an agent signs in as the app from a hosting provider, walks every claim ID, exports 380,000 policyholder records and sends them out. **Without a defender the data is gone at minute 10. A human-only team loses at every analyst speed we tried (10, 30 and 60 minutes).**

![Leaked key: clocks](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/ins-07-key-race.png)

This scenario includes a mistake by the model, and it shows how the design copes. At T+0 the leak alert arrives and Laya proposes rotating the secret. Rotation breaks the real app, so it is queued for review. At T+3 the app signs in from the hosting address, and **Laya says NO_ACTION**. That is wrong, and the demo marks it "too soft":

![Laya's miss](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/ins-09-key-miss.png)

The same sign-in also made the planner assess the address it came from, and Laya blocked that address one second later. Blocking something triggers the **hunt**: the planner re-checks everything linked to the blocked node. The app now carries one more strong signal ("used 203.0.113.77, which was blocked as an attack source"), and this time Laya isolates it, at T+0:03:05:

![The hunt corrects the miss](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/ins-10-key-isolate.png)

The planner log shows the whole chain, including the attacker trying the leaked secret again from another address and failing with "application disabled":

![Planner log](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/ins-11-key-planner.png)

The claims scrape at T+4 is blocked, and nothing is exported. One wrong call was absorbed by the loop within two seconds, because the decisions are written back into a shared graph and re-examined as the picture changes.

![Leaked key: graph and decisions](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/ins-08-key-work.png)

## Scenario 3: renewal season, no attacker

The false-positive test. Brokers lock themselves out after a forced password change, a broker downloads hundreds of renewal documents, a bad release floods the claims API with 404s, the actuarial batch exports the whole claims lake, and an auditor pulls 12,000 records. All of it is legitimate.

![Renewal season](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/ins-12-renewal-work.png)

Laya did propose blocking the partner broker office's network. It never ran. Blocking a known partner network is high blast radius, so it needs review, and the validator rejected it anyway because the only evidence was benign (six failures a minute at most). A small LLM proposed the same block and was rejected for the same reason. The analyst chose MONITOR.

![The broker office block that never happened](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/ins-13-broker-office-held.png)

The busy broker is judged against their own usual volume, not a global threshold:

![Renewal-season documents](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/ins-14-renewal-docs.png)

And 2,300 not-found errors from the company's own web servers right after a release are recognised for what they are:

![404s after a release](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/ins-15-release-404s.png)

## The numbers

![Insurance scorecard](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/ins-16-scorecard.png)

With the default settings (gate τ = 0.30, analyst answers in 30 minutes, System 2 on), measured with Laya running live in the browser:

| Scenario | No defender | Human analysts only | Typed-decision loop |
|---|---|---|---|
| Broker portal | data stolen at 0:32 | stopped by a 10-minute analyst; 30- and 60-minute analysts lose (data stolen at 0:32) | prevented, contained at 0:18 |
| Leaked API key | data stolen at 0:10 | data stolen at 0:10 at every analyst speed | prevented, contained at 0:03 |
| Renewal season | – | – | 0 legitimate users blocked |

- **Laya's proposals matched the ground truth on 32 of 34 insurance decisions.** One miss (the NO_ACTION above) was corrected by the hunt within two seconds. The other (blocking the broker office) was stopped by the gate and the validator.
- **Across all 432 replays of the insurance tab** (every threshold, analyst speed and System 2 setting the page offers) there were **zero false containments and zero legitimate events blocked.**
- With the gate at τ ≤ 0.4, both attacks are stopped at every analyst speed, including with no analyst on shift.
- Laya takes about 1 to 2 seconds per decision in the browser. The small LLM used for second opinions takes 12 to 35 seconds, which is why it only sees held cases.

## Where this helps an insurer

- **Broker and agent portals.** Credential stuffing and legacy logins without MFA are the usual way in. Blocking the source in seconds stops the chain before any data moves.
- **Claims and policy APIs.** Detecting ID-walking that returns other customers' records catches IDOR abuse even before the flaw is patched.
- **Data platforms.** Judging exports against each identity's normal volume lets nightly actuarial jobs run untouched while a 168× spike from a broker account is contained.
- **Regulatory reporting.** Breach-notification rules ask what happened, when, and what was done. A typed decision with timestamps, evidence and event references is that record, and the incident report is generated from it.
- **Fewer false alarms.** Renewal season, release bugs and approved audits are exactly the things that make naive rules block real work. Here they produce MONITOR or NO_ACTION, with the reason attached.

## Limits

- Everything is synthetic, and the scenarios are small (34 decisions at default settings). The numbers show the mechanism, not production accuracy.
- "Usual volume" is hard-coded per identity in the demo. A real deployment would learn baselines from history, per season.
- The 421M model was chosen so the demo runs in a browser. A bigger decision model, or one fine-tuned on insurance security events, fits the same loop and would give better-calibrated confidence. The guardrails stay the same.
- Nothing acts on a real system. Wiring the actions to an identity provider, an API gateway and a data platform is the next step, with the same validator in front.

## Try it

Open https://vishalmysore.github.io/layaVsArtex/?domain=insurance, pick a scenario and press Play. No download is needed: the replays use answers recorded from the same models. Load the decision model (about 280 MB, cached by your browser) to run it live. Then slide the gate to "never", untick System 2, and watch a human-only team lose the leaked-key race.

*Inspired by Microsoft Threat Intelligence, "What defenders need to know about ARTEX" (Microsoft Security Blog, 25 November 2026). Laya typed-decisions model by ConvAI Innovations (Apache-2.0); System 2 via WebLLM. Educational project, synthetic data only.*
