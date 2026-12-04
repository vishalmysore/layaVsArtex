# Simulating an AI Agent Attack on an Insurer: Can Typed Decisions Stop a 380,000-Record Data Theft?

![Simulated attack and defence, in pictures](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/insurance.gif)

**An AI agent can steal hundreds of thousands of insurance records in minutes.** This is a browser simulation of a fictional insurer, built as an educational demo, not a real incident. In it, a leaked API key let an attacker export 380,000 policyholder records and send them out of the company **ten minutes** after the leak. Human analyst workflows lost every time, whether the analyst answered in 10, 30 or 60 minutes. A typed-decision defense loop running in a browser tab **stopped the attack in three minutes**, and in a separate replay of a busy, legitimate renewal season it **never blocked a single real user.**

> **Results (insurance replays, live model)**
>
> - ✅ **32 / 34** decisions matched the ground truth
> - ✅ **432** replay runs across every setting
> - ✅ **0** false containments
> - ✅ **0** legitimate users or events blocked
> - ✅ Leaked-key attack contained at **T+0:03** (data stolen at T+0:10 without a defender)
> - ✅ Broker-portal attack contained at **T+0:18** (data stolen at T+0:32 without a defender)

*Educational project on synthetic data: every insurer, broker, record, address and ticket is made up. No attack tooling, no real systems, not affiliated with Microsoft or ConvAI Innovations. The decision model, Laya, is built by [ConvAI Innovations](https://huggingface.co/convaiinnovations/laya-typed-decisions).*

Live demo: https://vishalmysore.github.io/layaVsArtex/?domain=insurance · Code: https://github.com/vishalmysore/layaVsArtex

## What is a typed decision?

Instead of letting an LLM write free-text security advice or invent its own commands, the decision model, **Laya** (a 421M encoder that runs in the browser), **chooses one action from a closed list**:

```
BLOCK_IP                    block a network address
DISABLE_ACCOUNT             disable a user account
REQUIRE_MFA / REVOKE_SESSIONS
ISOLATE_SERVICE_PRINCIPAL   cut off an app identity
ROTATE_SECRET               replace an app's secret (irreversible: always reviewed)
MONITOR                     watch closely
NO_ACTION                   leave it alone
```

Every choice must **cite evidence** that plain code found in the logs, pointing at real event IDs, and must **pass a validator** before it runs:

1. The action must be on the list, and fit the target.
2. No evidence, no decision. Evidence the workers never found is rejected.
3. Taking access away needs at least one strong signal.
4. Reversible actions run in seconds. Irreversible or high-impact ones (rotating a production secret, blocking a partner's office) wait for review.

That is the whole idea. The model is fast and bounded. The guardrails make it safe to let it act.

## The threat

Agentic attack frameworks such as ARTEX ([Microsoft's write-up](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/)) use no new tricks. They run old ones at machine speed. Against an insurer that means credential stuffing on broker portals, walking record IDs on a claims API to find other customers' records (an IDOR), bulk downloads from document stores, secrets left in front-end code or public repos, and exports to outside file-sharing sites.

Each step looks like normal work on its own. Brokers download documents. Batch jobs export the claims lake nightly. Release bugs cause floods of 404s. So the insurance workers judge **data access against each identity's own normal**:

| Signal | Strong when | Benign when |
|---|---|---|
| Claims-API scraping | requests walk claim IDs and return other customers' records | 404s from the company's own web servers right after a release ticket |
| Bulk export | about 10× or more of that identity's usual volume | in line with that identity's usual volume |
| External transfer | data is sent to an outside file-sharing site | – |
| Approved export | – | done under an approval ticket |

A broker who usually takes 25 documents a day downloading 4,200 is an attack. A broker in renewal season who usually takes about 450 downloading 380 is not.

![The insurance tab](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/ins-01-tab.png)

## Scenario 1: broker portal to policyholder data

The agent stuffs credentials into the broker portal from hosting addresses and finds a broker on a legacy login with no MFA. Its plan is to scrape the claims API, mass-download policy documents, sign in as the claims app with a secret from the portal's source map, export the claims lake, and ship it out. **Without a defender, the data leaves at minute 32.**

With the loop running, each stuffing address is blocked about two seconds after its burst arrives. The sign-in with the guessed password comes from an address that is already blocked, so it fails. The agent retries from a fresh address, which is blocked within two seconds as well. The scrape, the download, the lake export and the exfiltration never happen. Meanwhile the nightly actuarial batch exports 1.25 million records, in line with its usual 1.2 million, and is left alone.

![Broker portal: attacker vs defender](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/ins-02-broker-race.png)

## Scenario 2: a leaked API key, and a mistake the system recovered from

The claims API's secret is pushed to a public repository. Three minutes later an agent signs in as the app from a hosting provider. Without a defender, 380,000 records are exported and sent out by minute 10.

**Laya got this one wrong at first.** When the app signed in from the hosting address, it answered NO_ACTION. The same sign-in also made the planner assess that address, and Laya blocked it a second later. Blocking something triggers the **hunt**: the planner re-checks everything linked to the blocked node. The app now carried a new strong signal ("used an address that was blocked as an attack source"), and Laya isolated it at **T+0:03:05**. The scrape at T+4 failed, and nothing was exported.

![The hunt corrects the miss](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/ins-10-key-isolate.png)

One wrong call, absorbed by the loop in two seconds, because decisions are written into a shared graph and re-examined as the picture changes.

## Scenario 3: renewal season, no attacker

This is the false-positive test. Brokers lock themselves out after a forced password change, a broker downloads hundreds of renewal documents, a bad release floods the claims API with 404s, the actuarial batch exports the whole claims lake, and an auditor pulls records under a ticket. All of it is legitimate.

Laya proposed blocking the partner broker office's network. **It never ran.** Blocking a known partner network has a high blast radius, so it needs review, and the validator rejected it anyway because the only evidence was benign: six failed sign-ins a minute at most. A small LLM proposed the same block and was rejected too. The analyst chose MONITOR.

![The broker office block that never happened](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/ins-13-broker-office-held.png)

## The scorecard

![Insurance scorecard](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/ins-16-scorecard.png)

| Scenario | No defender | Human analysts only | Typed-decision loop |
|---|---|---|---|
| Broker portal | data stolen at 0:32 | a 10-minute analyst stops it; 30 and 60 minutes lose | contained at 0:18 |
| Leaked API key | data stolen at 0:10 | data stolen at 0:10 at every analyst speed | contained at 0:03 |
| Renewal season | – | – | 0 legitimate users blocked |

Settings: gate τ = 0.30, analyst answers in 30 minutes, small LLM on for held cases. Laya takes about 1 to 2 seconds per decision in the browser. The small LLM takes 12 to 35 seconds, which is why it only sees held cases. With the gate at τ ≤ 0.4, both attacks are stopped at every analyst speed, including with no analyst on shift.

## Where this helps an insurer

- **Broker and agent portals:** stop credential stuffing at the source before any data moves.
- **Claims and policy APIs:** catch ID-walking that returns other customers' records, even before the flaw is patched.
- **Data platforms:** let nightly jobs run untouched while a 168× spike from one account is contained.
- **Regulatory reporting:** each typed decision has a timestamp, evidence and event references, and the incident report is generated from them.
- **Fewer false alarms:** renewal season, release bugs and approved audits produce MONITOR or NO_ACTION, with the reason attached.

## Limits

- Everything is synthetic, and the scenarios are small (34 decisions at default settings). The numbers show the mechanism, not production accuracy.
- "Usual volume" is hard-coded per identity here. A real deployment would learn baselines from history, per season.
- The demo runs a browser build of an earlier Laya checkpoint, chosen so everything runs in a browser. Laya has been updated since, and the confidence numbers here describe the older build. A newer build, or a decision model fine-tuned on insurance security events, fits the same loop with the gate threshold re-tuned; the guardrails stay the same.
- Nothing acts on a real system yet. Wiring the actions to an identity provider, an API gateway and a data platform is the next step, with the same validator in front.

## Try it

Open https://vishalmysore.github.io/layaVsArtex/?domain=insurance, pick a scenario and press Play. No download is needed: the replays use answers recorded from the same models. Load the decision model (about 280 MB, cached by your browser) to run it live. Then slide the gate to "never", untick System 2, and watch a human-only team lose the leaked-key race.

<details>
<summary><b>More screenshots</b></summary>

Broker portal, incident graph and decision feed:
![Broker portal graph](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/ins-03-broker-work.png)

Blocking a credential-stuffing address:
![Stuffing block](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/ins-05-stuffing-card.png)

Blocking the retry address:
![Retry block](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/ins-04-retry-card.png)

Broker portal log stream, with the blocked sign-ins struck through:
![Broker log](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/ins-06-broker-log.png)

Leaked key, attacker and defender clocks:
![Leaked key clocks](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/ins-07-key-race.png)

Leaked key, incident graph and decision feed:
![Leaked key graph](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/ins-08-key-work.png)

Laya's initial miss:
![The miss](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/ins-09-key-miss.png)

Planner log showing the hunt:
![Planner log](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/ins-11-key-planner.png)

Renewal season, incident graph:
![Renewal graph](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/ins-12-renewal-work.png)

A busy broker judged against their own normal:
![Renewal documents](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/ins-14-renewal-docs.png)

404s after a release, recognised as benign:
![Release 404s](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/ins-15-release-404s.png)

</details>

*Inspired by Microsoft Threat Intelligence, "What defenders need to know about ARTEX" (Microsoft Security Blog, 25 November 2026). Laya typed-decisions model by ConvAI Innovations (Apache-2.0); System 2 via WebLLM. Educational project, synthetic data only.*
