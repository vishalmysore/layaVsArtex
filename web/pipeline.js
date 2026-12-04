// The log pipeline: what sits in front of the incident graph in a real deployment.
//
//   1. sources   three systems write raw lines in their own formats: the web server / WAF (combined access log),
//                the portal application (JSON lines) and the database (PostgreSQL-style audit log)
//   2. normalise one small parser per source turns each line into a record with common field names; lines that
//                do not parse are counted and dropped, and so is noise such as load-balancer health checks
//   3. join      records are grouped by client address, and database lines are attached to the web request that
//                caused them through the request id. Only the join says "these database errors came from that address"
//   4. aggregate each group becomes one event in the shape the incident graph already uses
//
// The parsers are plain code. An LLM can help write a parser for a new format once; it does not run per line.
// Step 1 is the simulated world (it renders the scenario as raw lines); steps 2 to 4 only ever see those lines.

const BASE_MS = Date.UTC(2026, 10, 14, 9, 0, 0);  // T+0 = 14 Nov 2026 09:00 UTC
const HOST_OF = { "customer-portal": "portal.example" };
const ASSET_OF = Object.fromEntries(Object.entries(HOST_OF).map(([a, h]) => [h, a]));
const LB = "10.0.0.5";  // the load balancer's health checks: noise the normaliser drops
const DB_USER = "portal_app@portaldb";
// variety the randomiser draws from. Every payload must match SQLI_RE and no benign query or user agent may
const SQLI_PAYLOADS = [
  "' UNION SELECT username,password_hash FROM accounts--",
  "1' OR '1'='1",
  "x' AND SLEEP(5)--",
  "' UNION SELECT NULL,table_name FROM information_schema.tables--",
  "') OR '1'='1'--",
  "1 UNION ALL SELECT NULL,NULL,version()--",
  "admin'/**/AND/**/SLEEP(3)#",
  "' AND 1=(SELECT COUNT(*) FROM accounts)--",
];
const BENIGN_Q = ["invoice", "order 4411", "refund", "shipping address", "password reset", "loyalty points", "gift card", "returns policy"];
const SHORT_PATHS = ["/search", "/products", "/account/orders", "/catalog", "/help", "/cart"];
const ATTACKER_UA = [
  "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
  "python-requests/2.32.3", "curl/8.11.0", "Go-http-client/1.1",
];
const TICKET_UA = [(t) => `Mozilla/5.0 (compatible; authorised-test; ticket=${t})`, (t) => `k6/0.55.0 (https://k6.io/) run=${t}`, (t) => `Burp Suite Professional; engagement ${t}`];
const DB_ERRORS = ['syntax error at or near "UNION"', "unterminated quoted string at or near \"'\"", 'invalid input syntax for type integer: "1\' OR \'1\'=\'1"', "canceling statement due to statement timeout", 'column "null" does not exist'];
const STACK = ["    at Router.handle (/srv/portal/node_modules/express/lib/router/index.js:284:7)", "    at Layer.handle [as handle_request] (/srv/portal/node_modules/express/lib/router/layer.js:95:5)", "TypeError: Cannot read properties of undefined (reading 'id')", "    at async SearchController.run (/srv/portal/src/search.js:41:18)"];
const HOUSEKEEPING = ["checkpoint starting: time", "checkpoint complete: wrote 412 buffers (2.5%)", "automatic vacuum of table \"portaldb.public.sessions\": index scans: 1"];

/** A small seeded random generator (mulberry32): the same seed always writes the same logs. */
export function seeded(seed) {
  let a = seed >>> 0;
  const r = () => { a = (a + 0x6d2b79f5) >>> 0; let t = a; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
  r.int = (lo, hi) => lo + Math.floor(r() * (hi - lo + 1));
  r.pick = (arr) => arr[Math.floor(r() * arr.length)];
  r.shuffle = (arr) => { for (let i = arr.length - 1; i > 0; i--) { const j = Math.floor(r() * (i + 1)); [arr[i], arr[j]] = [arr[j], arr[i]]; } return arr; };
  return r;
}
const SQLI_RE = /(\bunion\b[\s\S]*\bselect\b|'\)?\s*or\s*'1'\s*=\s*'1|\bsleep\s*\(\d+\)|\bselect\b[\s\S]*\bfrom\b)/i;
const TICKET_RE = /\b([A-Z]{2,4}-\d{2,4}(?:-\d+)?)\b/;
const BLOCK_REASON = { 53003: "ip_blocklist", 50057: "account_disabled", 50076: "mfa_required", session: "session_revoked" };
const REASON_CODE = Object.fromEntries(Object.entries(BLOCK_REASON).map(([c, r]) => [r, isNaN(c) ? c : Number(c)]));
// simulation bookkeeping that no log carries: ground truth and the attack script's own flags
const SIDECAR = ["id", "step", "base", "actor", "label", "mitre", "session", "noReauth", "retried"];

const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const pad = (n, w = 2) => String(n).padStart(w, "0");
const clf = (ms) => { const d = new Date(ms); return `${pad(d.getUTCDate())}/${MON[d.getUTCMonth()]}/${d.getUTCFullYear()}:${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())} +0000`; };
const pgTime = (ms) => new Date(ms).toISOString().replace("T", " ").replace("Z", " UTC");
const fmt = (n) => Number(n).toLocaleString("en-US");
const WORDS = ["admin", "backup", "wp-login.php", ".git/config", "api/v1/users", "phpmyadmin", "config.bak", "debug", "server-status", "old", "test", "uploads", ".env", "console", "login", "static"];

// ------------------------------------------------------------------------------------------------ 1. the world
/** Render one scenario event as the raw lines the three systems would write. */
export function renderRaw(ev, dir, rid, rng = seeded(1)) {
  const out = { web: [], app: [], db: [] };
  const t0 = BASE_MS + Math.round(ev.t * 60000);
  const hex = () => rng.int(0, 0xffff).toString(16).padStart(4, "0");
  const nextRid = () => `r${(rid.n++).toString(16)}${hex()}`;
  const web = [], db = [];   // [ms, line] pairs, sorted by time at the end
  if (ev.type === "probe") {
    const host = HOST_OF[ev.asset] || ev.asset;
    const n = ev.requests, W = ev.window * 60000;
    if (!Number.isInteger(ev.window) || n < 2 || n < ev.paths) throw new Error(`probe ${ev.id}: the log writer needs a whole-minute window and at least as many requests as paths`);
    const ticketUa = ev.ticket ? rng.pick(TICKET_UA)(ev.ticket) : null;
    // exactly ev.paths distinct paths, each requested at least once
    let paths;
    if (ev.paths <= SHORT_PATHS.length) paths = rng.shuffle([...SHORT_PATHS]).slice(0, ev.paths);
    else { const set = new Set(); while (set.size < ev.paths) set.add(`/${rng.pick(WORDS)}${rng() < 0.7 ? "-" + rng.int(1, 99999) : ""}${rng() < 0.2 ? rng.pick([".php", ".bak", ".old", ".json"]) : ""}`); paths = [...set]; }
    const reqs = Array.from({ length: n }, (_, i) => ({ path: i < paths.length ? paths[i] : rng.pick(paths) }));
    // arrival times: the first at the event time, one in the window's last half-minute, the rest anywhere in between
    reqs.forEach((r, i) => (r.ms = i === 0 ? t0 : i === 1 ? t0 + W - rng.int(1000, 30000) : t0 + rng.int(0, W - 1000)));
    const idx = rng.shuffle(reqs.map((_, i) => i));
    const sq = ev.sqli || 0, nf = ev.notFound || 0;
    const sqli = idx.slice(0, sq), rest = idx.slice(sq);
    for (const i of sqli) reqs[i].q = "q=" + encodeURIComponent(rng.pick(SQLI_PAYLOADS));
    for (const i of rest.slice(0, nf)) reqs[i].status = 404;
    for (const i of rest.slice(nf)) if (reqs[i].path === "/search") reqs[i].q = "q=" + encodeURIComponent(rng.pick(BENIGN_Q));
    if (!ev.blocked) {
      const pool = rng.shuffle([...sqli]);
      for (const i of pool.slice(0, ev.dbErrors || 0)) reqs[i].dbErr = rng.pick(DB_ERRORS);
      if (ev.dumped) {   // the dump arrives in a handful of big reads, each logged by the database audit policy
        const k = Math.min(rng.int(6, 14), pool.length - (ev.dbErrors || 0));
        const cuts = Array.from({ length: k - 1 }, () => rng.int(1, ev.dumped - 1)).sort((a, b) => a - b);
        const sizes = [...cuts, ev.dumped].map((c, j, arr) => c - (j ? arr[j - 1] : 0));
        if (sizes.some((x) => x <= 0)) sizes.splice(0, sizes.length, ev.dumped);   // (a tie in the cuts: one big read)
        pool.slice(ev.dbErrors || 0).slice(0, sizes.length).forEach((i, j) => (reqs[i].rows = sizes[j]));
      }
    }
    reqs.sort((a, b) => a.ms - b.ms);
    const pid = rng.int(2000, 9000);
    for (const r of reqs) {
      const id = nextRid();
      const status = ev.blocked ? 403 : r.status || (r.dbErr ? 500 : 200);
      const ua = ticketUa || rng.pick(ATTACKER_UA);
      web.push([r.ms, `${ev.ip} - - [${clf(r.ms)}] "GET ${r.path}${r.q ? "?" + r.q : ""} HTTP/1.1" ${status} ${status === 200 ? rng.int(900, 48000) : rng.int(120, 260)} "-" "${ua}" host=${host} rid=${id} waf=${ev.blocked ? "deny" : "allow"}`]);
      if (r.dbErr) { const m = r.ms + rng.int(3, 80); db.push([m, `${pgTime(m)} [${pid}] ${DB_USER} ERROR:  ${r.dbErr} app_request_id=${id}`]); }
      if (r.rows) { const m = r.ms + rng.int(20, 400); db.push([m, `${pgTime(m)} [${pid}] ${DB_USER} LOG:  AUDIT: READ rows=${r.rows} table=accounts columns=username,password_hash app_request_id=${id}`]); }
    }
  } else if (ev.type === "signin") {
    let back = 0;
    for (let i = 0; i < (ev.priorFails || 0); i++) { back += rng.int(2000, 20000); out.app.unshift(JSON.stringify({ time: new Date(t0 - back).toISOString(), level: "warn", logger: "portal.auth", msg: "login", username: ev.user, client_ip: ev.ip, result: "denied", reason: "invalid_password" })); }
    out.app.push(JSON.stringify({ time: new Date(t0).toISOString(), level: "info", logger: "portal.auth", msg: "login", username: ev.user, client_ip: ev.ip, mfa: ev.mfa === "satisfied" ? "passed" : ev.mfa, result: ev.blocked ? "denied" : "success", ...(ev.blocked ? { reason: BLOCK_REASON[ev.blockCode] } : {}), session: hex() + hex() }));
  } else if (ev.type === "config_change") {
    out.app.push(JSON.stringify({ time: new Date(t0).toISOString(), level: "info", logger: "portal.admin", msg: "admin_change", username: ev.by.replace(/^user:/, ""), client_ip: ev.ip, site: HOST_OF[ev.asset] || ev.asset, summary: ev.change, ...(ev.ticket ? { change_ticket: ev.ticket } : {}), result: ev.blocked ? "denied" : "success", ...(ev.blocked ? { reason: BLOCK_REASON[ev.blockCode] } : {}) }));
  } else {
    throw new Error(`the pipeline has no log format for ${ev.type} events`);
  }
  // the noise every real stream carries, a random amount of it
  const span = ev.type === "probe" ? ev.window * 60000 : 60000;
  for (let i = rng.int(1, 4); i > 0; i--) { const m = t0 + rng.int(0, span - 1000); web.push([m, `${LB} - - [${clf(m)}] "GET /healthz HTTP/1.1" 200 2 "-" "ELB-HealthChecker/2.0" host=portal.example rid=${nextRid()} waf=allow`]); }
  for (let i = rng.int(1, 2); i > 0; i--) { const m = t0 + rng.int(0, span - 1000); web.push([m, `${ev.ip || LB} - - [${clf(m)}] "GET /static/app.${hex()}.js HT`]); }   // cut short by a log rotation
  for (let i = rng.int(1, 3); i > 0; i--) out.app.push(rng.pick(STACK));
  for (let i = rng.int(1, 2); i > 0; i--) { const m = t0 + rng.int(0, span - 1000); db.push([m, `${pgTime(m)} [${rng.int(60, 99)}] LOG:  ${rng.pick(HOUSEKEEPING)}`]); }
  out.web = web.sort((a, b) => a[0] - b[0]).map((x) => x[1]);
  out.db = db.sort((a, b) => a[0] - b[0]).map((x) => x[1]);
  return out;
}

// ------------------------------------------------------------------------------------------------ 2. normalise
const WEB_RE = /^(\S+) \S+ \S+ \[(\d{2})\/(\w{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) \+0000\] "(\w+) ([^ ?"]+)(?:\?([^ "]*))? HTTP\/[\d.]+" (\d{3}) (\d+) "[^"]*" "([^"]*)" host=(\S+) rid=(\S+) waf=(\w+)$/;
const DB_RE = /^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}) UTC \[\d+\] (\S+@\S+) (ERROR|LOG):\s+(.*?)\s*app_request_id=(\S+)$/;

export const PARSERS = {
  web(line) {
    const m = WEB_RE.exec(line);
    if (!m) return { error: "does not match the combined log format" };
    const ts = Date.UTC(+m[4], MON.indexOf(m[3]), +m[2], +m[5], +m[6], +m[7]);
    let query = m[10] || "";
    try { query = decodeURIComponent(query.replace(/\+/g, " ")); } catch { /* keep it encoded */ }
    const rec = { ts, src: "web", kind: "http", ip: m[1], method: m[8], path: m[9], query, status: +m[11], ua: m[13], host: m[14], rid: m[15], waf: m[16] };
    if (rec.path === "/healthz") return { drop: "health check" };
    return { rec };
  },
  app(line) {
    let j;
    try { j = JSON.parse(line); } catch { return { error: "not JSON (a stack-trace line)" }; }
    const ts = Date.parse(j.time);
    if (j.msg === "login") return { rec: { ts, src: "app", kind: "auth", user: j.username, ip: j.client_ip, mfa: j.mfa ?? null, outcome: j.result, reason: j.reason ?? null } };
    if (j.msg === "admin_change") return { rec: { ts, src: "app", kind: "admin", user: j.username, ip: j.client_ip, host: j.site, summary: j.summary, ticket: j.change_ticket ?? null, outcome: j.result, reason: j.reason ?? null } };
    return { drop: `app message "${j.msg}"` };
  },
  db(line) {
    const m = DB_RE.exec(line);
    if (!m) return /checkpoint|vacuum/.test(line) ? { drop: "database housekeeping" } : { error: "not an audit or error line" };
    const ts = Date.parse(m[1].replace(" ", "T") + "Z");
    const rec = { ts, src: "db", kind: "db", dbUser: m[2], level: m[3], rid: m[5] };
    if (m[3] === "LOG") {
      const a = /AUDIT: (\w+) rows=(\d+) table=(\w+) columns=(\S+)/.exec(m[4]);
      if (!a) return { drop: "database log line" };
      Object.assign(rec, { op: a[1], rows: +a[2], table: a[3], columns: a[4].split(",") });
    } else rec.message = m[4];
    return { rec };
  },
};

// ------------------------------------------------------------------------------------------------ 3 + 4. join, aggregate
function aggregate(recs, dir) {
  const facts = [];
  const web = recs.filter((r) => r.kind === "http"), db = recs.filter((r) => r.kind === "db");
  const auth = recs.filter((r) => r.kind === "auth"), admin = recs.filter((r) => r.kind === "admin");
  const events = [];
  const byIp = new Map();
  for (const r of web) (byIp.get(r.ip) || byIp.set(r.ip, []).get(r.ip)).push(r);
  const ridToIp = new Map(web.map((r) => [r.rid, r.ip]));
  for (const [ip, rs] of byIp) {
    const n = rs.length, span = rs[n - 1].ts - rs[0].ts;
    const ev = { type: "probe", asset: ASSET_OF[rs[0].host] || rs[0].host, ip, t: (rs[0].ts - BASE_MS) / 60000, requests: n, paths: new Set(rs.map((r) => r.path)).size };
    ev.window = Math.max(1, Math.ceil(span / 60000));   // the writer keeps bursts to whole minutes
    const nf = rs.filter((r) => r.status === 404).length;
    if (nf) ev.notFound = nf;
    const sq = rs.filter((r) => SQLI_RE.test(r.query)).length;
    if (sq) ev.sqli = sq;
    facts.push(`web: ${fmt(n)} requests from ${ip} to ${rs[0].host} → one event (${fmt(ev.paths)} paths${nf ? `, ${fmt(nf)} not found` : ""}${sq ? `, ${fmt(sq)} SQL-injection payloads by pattern` : ""})`);
    const mine = db.filter((d) => ridToIp.get(d.rid) === ip);
    const errs = mine.filter((d) => d.level === "ERROR"), reads = mine.filter((d) => d.op === "READ");
    if (sq || errs.length) ev.dbErrors = errs.length;
    if (reads.length) {
      ev.dumped = reads.reduce((a, d) => a + d.rows, 0);
      const tbl = reads[0].table, pw = reads.some((d) => d.columns.includes("password_hash"));
      ev.dumpUnit = tbl === "accounts" && pw ? "account rows with password hashes" : `${tbl} rows`;
      if (tbl === "accounts") ev.exposes = Object.keys(dir.users);
    }
    if (mine.length) facts.push(`db ⨝ web on request id: ${fmt(errs.length)} database error${errs.length === 1 ? "" : "s"}${reads.length ? ` and ${fmt(ev.dumped)} rows read from ${reads[0].table} (${reads[0].columns.join(", ")})` : ""} traced back to ${ip}`);
    if (mine.length) facts.push(`without the join, the database log alone says: ${fmt(errs.length)} errors${reads.length ? `, ${fmt(ev.dumped)} rows` : ""} for ${mine[0].dbUser}, no client address`);
    if (ev.exposes) facts.push(`accounts table read in full → exposes ${ev.exposes.join(", ")} (from the directory)`);
    const tk = TICKET_RE.exec(rs[0].ua);
    if (tk) { ev.ticket = tk[1]; facts.push(`ticket ${tk[1]} read from the user agent`); }
    if (rs.every((r) => r.waf === "deny")) { ev.blocked = true; ev.blockCode = 53003; facts.push(`every request denied by the WAF → blocked attempt`); }
    events.push(ev);
  }
  // a login burst for one user and address is one sign-in event: the failures before the last line are priorFails
  const logins = new Map();
  for (const r of auth) { const k = r.user + "|" + r.ip; (logins.get(k) || logins.set(k, []).get(k)).push(r); }
  for (const rs of logins.values()) {
    const last = rs[rs.length - 1];
    const ev = { type: "signin", user: last.user, ip: last.ip, mfa: last.mfa === "passed" ? "satisfied" : last.mfa, priorFails: rs.length - 1, t: (last.ts - BASE_MS) / 60000 };
    if (last.outcome === "denied") { ev.blocked = true; ev.blockCode = REASON_CODE[last.reason]; }
    facts.push(`app: login ${last.user} from ${last.ip}, MFA ${last.mfa}, ${last.outcome}${last.reason ? ` (${last.reason})` : ""} → sign-in event`);
    events.push(ev);
  }
  for (const r of admin) {
    const ev = { type: "config_change", by: "user:" + r.user, ip: r.ip, asset: ASSET_OF[r.host] || r.host, change: r.summary, t: (r.ts - BASE_MS) / 60000 };
    if (r.ticket) ev.ticket = r.ticket;
    if (r.outcome === "denied") { ev.blocked = true; ev.blockCode = REASON_CODE[r.reason]; }
    facts.push(`app: admin change by ${r.user} from ${r.ip}${r.ticket ? ` under ${r.ticket}` : ", no change ticket"}, ${r.outcome} → admin-change event`);
    events.push(ev);
  }
  return { events, facts };
}

/** Lines worth showing from a batch: the interesting ones first, the rest in order, up to n. */
function sample(lines, recs, n = 6) {
  const hot = new Set();
  recs.forEach((r, i) => { if (r && (r.kind !== "http" || SQLI_RE.test(r.query) || r.status >= 400)) hot.add(i); });
  const pick = [...hot].slice(0, n - 2);
  for (let i = lines.length - 1; pick.length < n && i >= 0; i--) if (!pick.includes(i)) pick.push(i);
  return pick.sort((a, b) => a - b).map((i) => ({ line: lines[i], rec: recs[i] || null }));
}

export class LogPipeline {
  constructor(dir, { onBatch, seed = 1 } = {}) {
    this.dir = dir; this.onBatch = onBatch; this.rid = { n: 0x1000 }; this.seed = seed; this.rng = seeded(seed);
    this.totals = { web: { lines: 0, parsed: 0, dropped: 0, unparsed: 0 }, app: { lines: 0, parsed: 0, dropped: 0, unparsed: 0 }, db: { lines: 0, parsed: 0, dropped: 0, unparsed: 0 }, events: 0 };
  }

  /** One scenario event in, the event rebuilt from raw lines out (with the simulation's bookkeeping carried over). */
  ingest(ev) {
    const raw = renderRaw(ev, this.dir, this.rid, this.rng);
    const recs = [], per = {}, samples = {}, errors = [];
    for (const src of ["web", "app", "db"]) {
      const c = { lines: raw[src].length, parsed: 0, dropped: 0, unparsed: 0 };
      const rs = raw[src].map((line) => {
        const r = PARSERS[src](line);
        if (r.rec) { c.parsed++; recs.push(r.rec); return r.rec; }
        if (r.drop) c.dropped++; else { c.unparsed++; errors.push(`${src}: ${r.error}`); }
        return null;
      });
      per[src] = c;
      for (const k of Object.keys(c)) this.totals[src][k] += c[k];
      samples[src] = sample(raw[src], rs);
    }
    recs.sort((a, b) => a.ts - b.ts);
    const { events, facts } = aggregate(recs, this.dir);
    if (events.length !== 1) throw new Error(`expected one event from the batch, got ${events.length}`);
    const out = events[0];
    for (const k of SIDECAR) if (ev[k] !== undefined) out[k] = ev[k];
    this.totals.events++;
    this.onBatch?.({ seed: this.seed, ev: out, per, samples, facts, errors, totals: this.totals });
    return out;
  }
}
