// Workers: turn the incident graph into evidence for one triage intent. This is plain code, not a model, so every
// signal is a counted fact with the log events it came from. The model only weighs the evidence; it never makes any.
//
// strength: "strong" (an attack pattern on its own), "weak" (suspicious but easy to fake or explain), "benign"
// (points to normal activity). The validator refuses any containing action without at least one strong signal.

const fmt = (n) => Number(n).toLocaleString("en-US");
const mins = (m) => (m < 1 ? "under a minute" : `${Math.round(m)} minute${Math.round(m) === 1 ? "" : "s"}`);
const CODE_TEXT = { 50126: "invalid password", 50053: "account locked", 50034: "unknown user", 7000215: "invalid client secret", 7000222: "expired client secret" };

function ipLabel(dir, ip) { return dir.ips[ip]?.label || "an unknown network"; }

/** Spray totals for an address (blocked bursts are counted separately: they show the agent coming back). */
function sprayOf(g, ip) {
  const ev = g.eventsOf("ip:" + ip).filter((e) => e.type === "spray");
  const ok = ev.filter((e) => !e.blocked), blocked = ev.filter((e) => e.blocked);
  const codes = {};
  for (const e of ok) for (const [c, n] of Object.entries(e.codes || {})) codes[c] = (codes[c] || 0) + n;
  return {
    ev, ok, blocked,
    fails: ok.reduce((a, e) => a + e.fails, 0), accounts: Math.max(0, ...ok.map((e) => e.accounts)),
    peak: Math.max(0, ...ok.map((e) => e.peak)), window: ok.reduce((a, e) => a + e.window, 0), codes,
    ua: new Set(ok.flatMap((e) => e.ua || [])),
  };
}

const codeList = (codes) => Object.entries(codes).sort((a, b) => b[1] - a[1]).map(([c, n]) => `${fmt(n)}× ${c} (${CODE_TEXT[c] || "error"})`).join(", ");

export function gatherEvidence(g, target) {
  const kind = target.split(":")[0], name = target.slice(target.indexOf(":") + 1);
  const dir = g.dir;
  const sig = [];
  const add = (id, strength, text, refs, mitre = []) => { if (refs.length) sig.push({ id, signal: id, strength, text, refs: [...new Set(refs)], mitre }); };
  const evs = g.eventsOf(target);

  if (kind === "ip") {
    const s = sprayOf(g, name);
    const known = dir.ips[name]?.known;
    if (s.fails >= 1000 || s.accounts >= 300) {
      add("password_spray", "strong", `${fmt(s.fails)} failed sign-ins against ${fmt(s.accounts)} accounts from this address, peaking at ${fmt(s.peak)} a minute: ${codeList(s.codes)}`, s.ok.map((e) => e.id), ["T1110.003"]);
    } else if (s.fails > 0) {
      add("failed_signins", known ? "benign" : "weak", `${fmt(s.fails)} failed sign-ins against ${fmt(s.accounts)} accounts over ${mins(s.window)}, at most ${fmt(s.peak)} a minute: ${codeList(s.codes)}`, s.ok.map((e) => e.id));
    }
    if (s.ok.length >= 2) add("repeated_bursts", "strong", `the same technique came back ${s.ok.length} times (minutes ${s.ok.map((e) => Math.round(e.t)).join(" and ")})`, s.ok.map((e) => e.id), ["T1110.003"]);
    if (s.blocked.length) add("retried_after_block", "strong", `${s.blocked.length} more burst${s.blocked.length > 1 ? "s" : ""} arrived after the address was blocked`, s.blocked.map((e) => e.id));
    if (!known && s.ua.size >= 3) add("user_agent_rotation", "weak", `${s.ua.size} different user agents (weak on its own: user agents are easy to change)`, s.ok.map((e) => e.id));
    const wins = evs.filter((e) => e.type === "signin" && !e.blocked);
    if (wins.length && s.fails >= 1000) add("success_after_spray", "strong", `${wins.map((e) => e.user).join(", ")} then signed in successfully from this address`, wins.map((e) => e.id), ["T1078.004"]);
    const spIn = evs.filter((e) => (e.type === "sp_signin" || e.type === "sp_fail") && !(dir.sps[e.sp]?.usualIps || []).includes(name));
    if (spIn.length) add("apps_from_address", "strong", `app ${[...new Set(spIn.map((e) => e.sp))].join(", ")} signed in (or tried to) from this address, which is not where it normally runs`, spIn.map((e) => e.id), ["T1078.004"]);
    const users = new Set(evs.filter((e) => e.type === "signin" && !e.blocked).map((e) => e.user));
    const used = evs.filter((e) => ["graph_burst", "github", "kv_read", "api_scrape", "data_export"].includes(e.type) && !e.blocked
      // insurance domain only (the cloud scenarios keep their original evidence): a known company host doing its job is not "used by an attacker"
      && !(dir.domain === "insurance" && dir.ips[name]?.known));
    if (used.length) add("activity_from_address", "strong", `the address was then used for ${[...new Set(used.map((e) => ({ graph_burst: "Graph reconnaissance", github: "code searches", kv_read: "Key Vault reads", api_scrape: "claims-API scraping", data_export: e.dest ? "sending data outside the company" : "bulk data exports" }[e.type])))].join(", ")}${users.size ? ` by ${[...users].join(", ")}` : ""}`, used.map((e) => e.id));
    if (known) add("known_network", "benign", `this is ${ipLabel(dir, name)}`, evs.slice(0, 1).map((e) => e.id));
    else add("unknown_network", "weak", `not a company network: ${ipLabel(dir, name)}`, evs.slice(0, 1).map((e) => e.id));
  }

  if (kind === "user") {
    const u = dir.users[name] || {};
    const signins = evs.filter((e) => e.type === "signin");
    const ok = signins.filter((e) => !e.blocked);
    for (const e of ok) {
      const s = sprayOf(g, e.ip);
      if (s.fails >= 1000) add("signin_from_spray_source", "strong", `signed in successfully from ${e.ip}, the address that sent ${fmt(s.fails)} failed sign-ins to the tenant`, [e.id, ...s.ok.map((x) => x.id)], ["T1078.004"]);
    }
    const noMfa = ok.filter((e) => e.mfa === "none");
    if (noMfa.length) add("no_mfa", "weak", `signed in without MFA${u.mfaExcluded ? " (this account is excluded from MFA)" : ""}`, noMfa.map((e) => e.id));
    const mfa = ok.filter((e) => e.mfa === "satisfied");
    if (mfa.length) add("mfa_passed", "benign", `completed MFA on ${mfa.length === 1 ? "the" : "every"} sign-in`, mfa.map((e) => e.id));
    const typos = ok.filter((e) => e.priorFails > 0 && (u.usualIps || []).includes(e.ip));
    if (typos.length) add("typos_at_office", "benign", `${typos.map((e) => e.priorFails).join(" and ")} wrong password${typos.some((e) => e.priorFails > 1) ? "s" : ""} from ${ipLabel(dir, typos[0].ip)}, then a successful sign-in`, typos.map((e) => e.id));
    const newLoc = ok.filter((e) => !(u.usualIps || []).includes(e.ip));
    if (newLoc.length) add("new_location", "weak", `first sign-in from ${[...new Set(newLoc.map((e) => `${e.ip} (${ipLabel(dir, e.ip)})`))].join(", ")}`, newLoc.map((e) => e.id));
    const gb = evs.filter((e) => e.type === "graph_burst" && !e.blocked);
    if (gb.length) add("graph_enumeration", "strong", `${fmt(gb[0].requests)} Microsoft Graph requests to ${gb[0].endpoints} different endpoints (users, apps, service principals, role assignments) in ${mins(gb[0].window)}`, gb.map((e) => e.id), ["T1087.004", "T1526"]);
    const gh = evs.filter((e) => e.type === "github" && !e.blocked);
    if (gh.length) add("secret_hunting", "strong", `searched code for "${gh[0].query}" across ${gh[0].searches} repositories and cloned ${gh[0].cloned} in ${mins(gh[0].window)}`, gh.map((e) => e.id), ["T1552.001"]);
    const blockedSession = evs.filter((e) => e.blocked && e.session);
    if (blockedSession.length) add("came_back_after_revoke", "strong", `${blockedSession.length} action${blockedSession.length > 1 ? "s" : ""} failed after the sessions were revoked, and the account signed in again`, blockedSession.map((e) => e.id));
    const pim = evs.filter((e) => e.type === "role_assign" && e.pim && e.ticket);
    if (pim.length) add("pim_with_ticket", "benign", `activated ${pim.map((e) => e.role).join(", ")} through PIM with approval ticket ${pim[0].ticket}`, pim.map((e) => e.id));
    const tick = evs.filter((e) => e.type === "cred_add" && e.ticket && e.by === target);
    if (tick.length) add("change_ticket", "benign", `added a secret to ${tick[0].app} under change ticket ${tick[0].ticket}`, tick.map((e) => e.id));
    if (u.admin && !pim.length) add("admin_account", "weak", "holds an admin role", evs.slice(0, 1).map((e) => e.id));
  }

  if (kind === "sp") {
    const sp = dir.sps[name] || {};
    const usual = sp.usualIps || [];
    const leak = evs.filter((e) => e.type === "secret_alert");
    if (leak.length) add("secret_leaked", "strong", `GitHub secret scanning found this app's client secret in the ${leak[0].visibility} repository ${leak[0].repo}`, leak.map((e) => e.id), ["T1552.001"]);
    const guess = evs.filter((e) => e.type === "sp_fail" && e.code === 7000215 && !usual.includes(e.ip));
    if (guess.length) add("secret_guessing", "strong", `${guess.reduce((a, e) => a + e.count, 0)} sign-ins failed with error 7000215 (invalid client secret) from ${[...new Set(guess.map((e) => e.ip))].join(", ")} in ${mins(guess[0].window)}`, guess.map((e) => e.id), ["T1078.004"]);
    const expired = evs.filter((e) => e.type === "sp_fail" && e.code === 7000222 && usual.includes(e.ip));
    if (expired.length) add("expired_secret_on_usual_host", "benign", `${expired.reduce((a, e) => a + e.count, 0)} sign-ins failed with error 7000222 (expired client secret) from its usual host, ${ipLabel(dir, expired[0].ip)}`, expired.map((e) => e.id));
    const ins = evs.filter((e) => e.type === "sp_signin" && !e.blocked);
    const odd = ins.filter((e) => !usual.includes(e.ip));
    if (odd.length) add("signin_from_new_address", "strong", `signed in from ${[...new Set(odd.map((e) => `${e.ip} (${ipLabel(dir, e.ip)})`))].join(", ")}; it normally runs only on ${usual.map((ip) => ipLabel(dir, ip)).join(", ")}`, odd.map((e) => e.id), ["T1078.004"]);
    for (const e of odd) {
      const shared = g.eventsOf("ip:" + e.ip).filter((x) => x.type === "signin" && !x.blocked);
      if (shared.length) add("address_shared_with_user", "strong", `the same address was used by ${[...new Set(shared.map((x) => x.user))].join(", ")} minutes earlier`, [e.id, ...shared.map((x) => x.id)]);
    }
    const sched = ins.filter((e) => usual.includes(e.ip));
    if (sched.length && !odd.length) add("usual_host", "benign", `signs in from its usual host, ${ipLabel(dir, sched[0].ip)}`, sched.map((e) => e.id));
    const gb = evs.filter((e) => e.type === "graph_burst" && !e.blocked);
    if (gb.length) add("graph_enumeration", "strong", `${fmt(gb[0].requests)} Microsoft Graph requests to ${gb[0].endpoints} different endpoints in ${mins(gb[0].window)}`, gb.map((e) => e.id), ["T1087.004", "T1526"]);
    const kv = evs.filter((e) => e.type === "kv_read" && !e.blocked);
    const kvOdd = kv.filter((e) => !usual.includes(e.ip));
    if (kvOdd.length) {
      const first = [...odd, ...guess, ...leak].sort((a, b) => a.t - b.t)[0];
      add("vault_read", "strong", `read ${kvOdd.reduce((a, e) => a + e.secrets, 0)} secrets from ${[...new Set(kvOdd.map((e) => e.vault))].join(", ")}${first ? ` ${mins(kvOdd[0].t - first.t)} after ${first.type === "secret_alert" ? "the leak alert" : "its first sign-in from a new address"}` : ""}`, kvOdd.map((e) => e.id), ["T1555.006"]);
    }
    const kvUsual = kv.filter((e) => usual.includes(e.ip));
    if (kvUsual.length && !kvOdd.length) add("routine_vault_read", "benign", `read ${kvUsual[0].secrets} secrets from ${kvUsual[0].vault} from its usual host, as it does on every deployment`, kvUsual.map((e) => e.id));
    const creds = evs.filter((e) => e.type === "cred_add" && e.app === name && !e.blocked);
    const rogue = creds.filter((e) => !e.ticket);
    if (rogue.length) add("credential_added_without_ticket", "strong", `a new client secret was added to this app by ${rogue[0].by === target ? "the app itself" : rogue[0].by} with no change ticket`, rogue.map((e) => e.id), ["T1098.001"]);
    const ticketed = creds.filter((e) => e.ticket);
    if (ticketed.length) add("rotation_under_ticket", "benign", `${ticketed[0].by.replace(/^user:/, "")} added a new secret under change ticket ${ticketed[0].ticket}`, ticketed.map((e) => e.id));
    const roles = evs.filter((e) => e.type === "role_assign" && e.target === target && !e.blocked);
    const selfRole = roles.filter((e) => !e.pim && !e.ticket);
    if (selfRole.length) add("self_assigned_role", "strong", `${selfRole[0].by === target ? "it assigned itself" : "it was given"} ${selfRole[0].role} on ${selfRole[0].scope} without PIM or a ticket`, selfRole.map((e) => e.id), ["T1098.003"]);
    const blocked = evs.filter((e) => e.blocked);
    if (blocked.length) add("retried_after_block", "strong", `${blocked.length} attempt${blocked.length > 1 ? "s" : ""} to use the app failed after it was contained, and the attacker kept trying`, blocked.map((e) => e.id));
  }
  // data access (insurance domain): claims-API scraping and bulk exports, judged against the principal's usual volume
  if (kind === "user" || kind === "sp") {
    const pr = (kind === "user" ? dir.users[name] : dir.sps[name]) || {};
    const usual = pr.usualIps || [];
    const storeName = (s) => dir.stores?.[s] || s;
    const sum = (arr, k) => arr.reduce((a, e) => a + (e[k] || 0), 0);
    const scr = evs.filter((e) => e.type === "api_scrape" && !e.blocked && e.principal === target);
    const idor = scr.filter((e) => e.sequential && e.foreign > 0);
    if (idor.length) add("claims_scraping", "strong", `${fmt(sum(idor, "requests"))} claims-API requests walking claim IDs one by one in ${mins(idor[0].window)}: ${fmt(sum(idor, "notFound"))} not found or forbidden, ${fmt(sum(idor, "foreign"))} records belonging to other customers`, idor.map((e) => e.id), ["T1190", "T1213"]);
    const rel = scr.filter((e) => !e.sequential && e.ticket && usual.includes(e.ip));
    if (rel.length) add("errors_after_release", "benign", `${fmt(sum(rel, "notFound"))} not-found errors from its usual host, ${ipLabel(dir, rel[0].ip)}, right after release ${rel[0].ticket}; no records outside its own scope`, rel.map((e) => e.id));
    const odd = scr.filter((e) => !idor.includes(e) && !rel.includes(e));
    if (odd.length) add("api_error_burst", "weak", `a burst of ${fmt(sum(odd, "requests"))} API requests with ${fmt(sum(odd, "notFound"))} errors`, odd.map((e) => e.id));
    const ex = evs.filter((e) => e.type === "data_export" && !e.blocked && e.principal === target);
    const out = ex.filter((e) => e.dest);
    if (out.length) add("external_transfer", "strong", `sent ${fmt(sum(out, "mb"))} MB from ${storeName(out[0].store)} to ${out[0].dest}`, out.map((e) => e.id), ["T1567.002"]);
    const inside = ex.filter((e) => !e.dest);
    const base = (e) => pr.baseline?.[e.store] || 50;
    const ticketed = inside.filter((e) => e.ticket);
    const huge = inside.filter((e) => !e.ticket && e.records / base(e) >= 10);
    const normal = inside.filter((e) => !e.ticket && e.records / base(e) <= 2 && usual.includes(e.ip));
    const above = inside.filter((e) => !ticketed.includes(e) && !huge.includes(e) && !normal.includes(e));
    if (huge.length) add("bulk_export", "strong", `exported ${fmt(huge[0].records)} ${huge[0].unit || "records"} from ${storeName(huge[0].store)} in ${mins(huge[0].window)}, about ${fmt(Math.round(huge[0].records / base(huge[0])))}× its usual volume`, huge.map((e) => e.id), ["T1530"]);
    if (above.length) add("export_above_usual", "weak", `exported ${fmt(above[0].records)} ${above[0].unit || "records"} from ${storeName(above[0].store)}, more than its usual volume of about ${fmt(base(above[0]))}`, above.map((e) => e.id));
    if (normal.length) add("routine_export", "benign", `exported ${fmt(normal[0].records)} ${normal[0].unit || "records"} from ${storeName(normal[0].store)} from ${kind === "user" ? "their usual location" : "its usual host"}, in line with ${kind === "user" ? "their" : "its"} usual volume of about ${fmt(base(normal[0]))}`, normal.map((e) => e.id));
    if (ticketed.length) add("export_under_ticket", "benign", `exported ${fmt(ticketed[0].records)} ${ticketed[0].unit || "records"} from ${storeName(ticketed[0].store)} under approval ticket ${ticketed[0].ticket}`, ticketed.map((e) => e.id));
  }

  // the hunt: links to things the defender already contained (this is what makes containment cascade)
  const contained = (id) => g.nodes.get(id)?.status === "contained";
  if (kind === "ip") {
    const users = evs.filter((e) => !e.blocked && (e.user || e.principal || e.sp)).map((e) => e.user ? "user:" + e.user : e.sp ? "sp:" + e.sp : e.principal);
    const hit = [...new Set(users)].filter(contained);
    if (hit.length) add("used_by_contained", "strong", `used by ${hit.join(", ")}, which the defender already contained`, evs.filter((e) => !e.blocked).map((e) => e.id).slice(0, 4));
  } else {
    const ips = [...new Set(evs.filter((e) => e.ip && !e.blocked).map((e) => "ip:" + e.ip))].filter(contained);
    if (ips.length) add("used_contained_address", "strong", `used ${ips.map((x) => x.slice(3)).join(", ")}, which was blocked as an attack source`, evs.filter((e) => ips.includes("ip:" + e.ip)).map((e) => e.id));
  }
  return sig;
}

/** The text Laya reads for one intent: the target and its evidence, one numbered line each. */
export function stateText(g, target, signals) {
  const kind = target.split(":")[0], name = target.slice(target.indexOf(":") + 1);
  const what = { ip: `network address ${name}`, user: `user account ${g.dir.users[name]?.display || name}`, sp: `service principal (app) ${name}` }[kind];
  const note = kind === "user" ? g.dir.users[name]?.note : kind === "sp" ? g.dir.sps[name]?.note : null;
  return [`Target: ${what}${note ? ` (${note})` : ""}.`, "Evidence:", ...signals.map((s, i) => `${i + 1}. ${s.text}.`)].join("\n");
}

export { CODE_TEXT };
