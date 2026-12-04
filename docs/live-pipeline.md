# The Database Saw the Attack. It Just Didn't Know Who Did It.

*How 11,600 raw log lines from a web server, an application and a database become 9 decisions that stop an AI-driven SQL injection before it plants a web shell, all in a browser tab.*

![Raw logs flowing through the parsers and the join into typed decisions](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/lp-01-flow.gif)

An autonomous attack agent finds an injectable search field on a customer portal. In four minutes it sends 1,380 SQL-injection payloads and reads **48,210 account rows with password hashes** out of the database.

Every system involved writes it down:

- **The web server** logs 1,450 requests from one address, many carrying `' UNION SELECT …` in the query string. It does not know whether any of them worked.
- **The database** logs 17 errors and ten huge reads from the `accounts` table. It does not know where they came from: every query arrives as the application's own database user.
- **The application** logs nothing unusual at all. Ten minutes later, it will log a successful admin login.

No single log tells the story. The web log has the **who** but not the **damage**. The database log has the **damage** but not the **who**. The one field that connects them is a request id that both of them happen to record.

This article walks through the **Live pipeline** tab of the [layaVsArtex demo](https://vishalmysore.github.io/layaVsArtex/?domain=pipeline): three raw log sources, one parser per format, a join on request id, and a typed-decision loop that reads only what the pipeline rebuilt.

> **Results (Live pipeline tab, default settings)**
>
> - ✅ **11,649** raw lines in (seed 7), **9 events** out, **9 decisions**
> - ✅ Web shell **prevented**: contained at **T+0:15:02**. Without a defender, the agent plants it at T+0:12
> - ✅ **0** false containments, **0** legitimate events blocked. In the pentest week, **34,459** raw lines became 7 events and 8 decisions, and the contracted firm running the same SQL injection under a ticket was never blocked
> - ✅ Randomise the logs with any seed: the lines change completely, and the outcome does not

*Educational project on synthetic data. Every company, user, address and ticket is made up. The attack models the publicly described behaviour of autonomous pentest agents such as PentAGI used without permission; not affiliated with that project, ConvAI Innovations or any log vendor. The decision model is [Laya](https://huggingface.co/convaiinnovations/laya-typed-decisions) by ConvAI Innovations; the demo runs a browser build of an earlier checkpoint.*

## The three sources

The tab writes every step of the attack as the lines three real systems would produce:

**Web server / WAF**, combined access log:

```
203.0.113.101 - - [14/Nov/2026:09:06:00 +0000] "GET /products?q='%20UNION%20SELECT%20username%2Cpassword_hash%20FROM%20accounts-- HTTP/1.1" 200 14917 "-" "python-requests/2.32.3" host=portal.example rid=r2324c waf=allow
```

**Portal application**, JSON lines:

```json
{"time":"2026-11-14T09:10:00.000Z","level":"info","logger":"portal.auth","msg":"login","username":"admin.patel","client_ip":"203.0.113.102","mfa":"none","result":"success","session":"9f3ac1d2"}
```

**Database**, PostgreSQL-style audit log:

```
2026-11-14 09:06:19.793 UTC [3100] portal_app@portaldb ERROR:  syntax error at or near "UNION" app_request_id=r2324c
2026-11-14 09:09:48.487 UTC [3100] portal_app@portaldb LOG:  AUDIT: READ rows=5370 table=accounts columns=username,password_hash app_request_id=r3a646d
```

Look at the database lines. There is no client address anywhere, only `portal_app@portaldb`, the application's own login. From the database's point of view, the attack came from the portal.

Each source also carries the noise every real stream has: load-balancer health checks, lines cut in half by log rotation, Node.js stack traces, and database housekeeping (checkpoints, autovacuum). The pipeline has to get through all of it.

## Stage 1: normalise

Every format gets one small parser, written as plain code. Each line becomes a record with the same field names (`ts, src, kind, ip, user, rid, status, …`), whichever system wrote it:

```js
web(line) {
  const m = WEB_RE.exec(line);
  if (!m) return { error: "does not match the combined log format" };
  const rec = { ts, src: "web", kind: "http", ip: m[1], method: m[8], path: m[9], query, status: +m[11],
                ua: m[13], host: m[14], rid: m[15], waf: m[16] };
  if (rec.path === "/healthz") return { drop: "health check" };
  return { rec };
},
```

Every line ends up in exactly one bucket: **parsed**, **dropped** (known noise) or **unparsed** (broken). The tab keeps a running count per source. Unparsed lines are counted, not ignored, because a sudden rise in them usually means a format changed somewhere upstream, and a pipeline that silently drops what it cannot read is blind exactly when it matters.

The parsers are deterministic code. An LLM is a good way to *write* a parser for a new log format, once, from a few samples. It is the wrong thing to run on 11,600 lines per incident.

## Stage 2: join and aggregate

This is the stage that turns logs into evidence.

1. **Group web records by client address.** 1,450 requests from `203.0.113.101` become one burst: 3 distinct paths, 1,380 queries matching an SQL-injection pattern, a 4-minute window.
2. **Join the database to the web on request id.** Each database line carries `app_request_id`, the id of the web request that caused it. Looking that id up in the web records gives the client address:

```js
const ridToIp = new Map(web.map((r) => [r.rid, r.ip]));
const mine = db.filter((d) => ridToIp.get(d.rid) === ip);
const errs = mine.filter((d) => d.level === "ERROR"), reads = mine.filter((d) => d.op === "READ");
```

3. **Enrich from what the company already knows.** A full read of the `accounts` table means every account in the directory is exposed. An approval ticket in the user agent (pentest firms and load-testing tools announce themselves) marks testing as approved.

Here is what the join changes:

| | What it says | Can it justify a block? |
|---|---|---|
| Web log alone | 1,380 SQL-injection payloads from 203.0.113.101; no idea if any worked | not on its own |
| Database log alone | 17 errors and 48,210 account rows read by `portal_app@portaldb`; no client address | there is nothing to block |
| **Joined on request id** | **203.0.113.101** sent the payloads, caused the errors, and received 48,210 account rows with password hashes; admin.patel and support.kim are exposed | **yes: strong evidence** |

![The join panel during the SQL-injection step](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/lp-02-join.png)

The same join pays off again ten minutes later. When `admin.patel` signs in from a fresh hosting address, the defender already knows that account was in the dumped table. "An account from the dump signed in from a new address" is strong evidence. "An admin signed in from somewhere new" is not.

## Stage 3: one event, the shape the loop already uses

Each group becomes one event, the same shape every other tab of the demo uses:

```json
{
  "type": "probe", "asset": "customer-portal", "ip": "203.0.113.101", "t": 6,
  "requests": 1450, "paths": 3, "window": 4, "sqli": 1380, "dbErrors": 17,
  "dumped": 48210, "dumpUnit": "account rows with password hashes",
  "exposes": ["admin.patel", "support.kim"]
}
```

From here, nothing is new: the event goes into the incident graph, the planner issues an intent, plain-code evidence workers grade the signals, and Laya picks one action from a closed list, checked by the gate and the validator.

## What happened

![The race: web shell prevented](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/lp-03-race.gif)

| Minute | Raw logs | Rebuilt event | Decision |
|---|---|---|---|
| 0 | 9,400 web lines, 9,100 of them 404s | a scan: weak evidence | monitor the address |
| 6 | 1,450 web lines + 27 database lines, joined on request id | SQL injection that worked: strong | **block 203.0.113.101** two seconds later |
| 10 | one app login line: admin.patel, MFA none, from a new address | a dumped account signing in: strong | **block 203.0.113.102**; the web shell upload at minute 12 fails |
| 15 | one app login line from a third address | the same account, again | **block 203.0.113.103**; the second upload at minute 17 fails |

The planner, the graph and the decision cards are the same as in every other tab. The only difference is what came in: raw lines instead of clean events. The log stream tab shows where each event came from, for example "Web / WAF ⨝ database (joined)":

![The log stream: each event labelled with the sources it was rebuilt from](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/lp-07-log.png)

![Typed decisions built from the joined evidence](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/lp-04-work.png)

## Randomise the logs

Real logs never look the same twice. So the tab has a **Log seed** box and a **🎲 Randomise logs** button. Each seed writes the same attack as completely different raw lines:

- when each request arrives inside the burst
- which paths get scanned, and which requests carry which of 8 injection payloads
- which requests hit a 404, and which cause which of 5 database errors
- how the 48,210-row dump is split across 6 to 14 reads
- user agents, request ids, response sizes and database process ids
- how much noise each source carries

![The SQL-injection step under six different seeds: different lines, same event](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/lp-05-seeds.gif)

The animation shows the same minute of the attack under six seeds. The raw lines on top change every time. The rebuilt event in the bottom right does not. That is the property you want from a pipeline: **the evidence depends on what happened, not on how it happened to be written down.**

The demo tests that property instead of assuming it. A unit test replays both scenarios under eight seeds and checks that every rebuilt event matches the scenario's own event, field for field. The same seed always writes the same lines, so any run can be shared with a link like `?domain=pipeline&seed=31337`.

## Restraint: the pentest week

The second scenario has no attacker, but its logs look like one:

- The contracted penetration-testing firm scans the portal and runs SQL injection under ticket PEN-2026-11.
- QA load-tests the portal with 24,000 requests from the company's test servers under ticket QA-77.
- The administrator deploys a release under change ticket CHG-1288.
- A support agent signs in from home.

![The pentest week through the pipeline](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/lp-06-pentest-week.gif)

Over the week the three sources wrote 34,459 raw lines, most of them the 24,000-request load test. They became 7 events and 8 decisions. The tickets come from the logs themselves: the testing tools put them in their user agents, and the release's admin-change line carries a change ticket. Nobody was blocked. The pentest firm ran the same injection as the attacker. What told them apart was a known network and an approved ticket, both read straight from the raw lines.

## What this means for real pipelines

- **Put a request id everywhere.** Generate it at the edge, pass it to the application, and write it into every database statement (for example through `application_name` or a query comment). Without it, the database log is evidence with no suspect.
- **Join before you judge.** The SQL-injection block happened because three weak-looking sources became one strong fact. No model, however large, can recover a join the pipeline never made.
- **Count what you cannot parse.** Parsed, dropped and unparsed are three different numbers. Watch the third one.
- **Let models write parsers, not read logs.** A parser is cheap, fast, testable and auditable. The decision model should see a few lines of plain evidence, not thousands of raw ones.
- **Make approved testing visible in the logs.** A ticket in the user agent or the change record is what kept the pentest firm from being blocked.
- **Test the pipeline with randomised input.** If a different but equivalent set of lines changes the decision, the pipeline is leaking noise into the evidence.

## Limits

- The collector groups lines one attack step at a time. A real pipeline windows by time and has to deal with late and out-of-order arrivals.
- The logs are synthetic: realistic formats and noise, but cleaner than production.
- One web app, three sources. A real SOC joins dozens, and the join keys are rarely this tidy.
- The decision model is a browser build of an earlier Laya checkpoint. Laya has been updated since, and these numbers describe the older build.

## Try it

![The Live pipeline tab](https://raw.githubusercontent.com/vishalmysore/layaVsArtex/main/docs/images/lp-00-tab.png)


Open https://vishalmysore.github.io/layaVsArtex/?domain=pipeline and press **Step**. Watch a step move through the three sources, the normaliser, the join and into the graph. Stop at minute 6 to see the database errors traced back to an address. Then press **🎲 Randomise logs** and step through again: different lines, same evidence, same decisions.

*Laya typed-decisions model by ConvAI Innovations (Apache-2.0), built on ModernBERT-large (Answer.AI, LightOn). System 2 via [WebLLM](https://github.com/mlc-ai/web-llm). Educational project, synthetic data only. Code: https://github.com/vishalmysore/layaVsArtex*
