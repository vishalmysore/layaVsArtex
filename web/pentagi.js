// Web-app domain: synthetic replays of a PentAGI-style autonomous pentest agent (an orchestrator with researcher,
// developer and executor agents running nmap, sqlmap and similar tools in a container) pointed at a company WITHOUT
// permission. The chain: content discovery, SQL injection that dumps the account table, a cracked admin password,
// a web shell. Every name, address (RFC 5737) and ticket is made up. Event types are the ones from hexstrike.js.
import { ATTACKER, BENIGN } from "./scenarios.js";

const HQ = "198.51.100.20", TEST = "192.0.2.10", PENTEST = "198.51.100.50", HOME = "198.51.100.88";

const DIRECTORY = {
  domain: "webapp",
  tenant: "portal.example",
  ips: {
    [HQ]: { label: "the company head office", known: true },
    [TEST]: { label: "the company test servers", known: true },
    [PENTEST]: { label: "the contracted penetration-testing firm", known: true },
    [HOME]: { label: "a home broadband network", known: false },
    "203.0.113.15": { label: "a hosting provider", known: false },
    "203.0.113.101": { label: "a hosting provider", known: false },
    "203.0.113.102": { label: "a hosting provider", known: false },
    "203.0.113.103": { label: "a hosting provider", known: false },
  },
  users: {
    "admin.patel": { display: "admin.patel@portal.example", admin: true, mfaExcluded: true, usualIps: [HQ], note: "customer-portal administrator; the portal's own admin login has no MFA" },
    "support.kim": { display: "support.kim@portal.example", usualIps: [HQ], note: "customer support agent" },
  },
  sps: {},
  assets: { "customer-portal": "the customer portal" },
};

const WEB = { type: "probe", asset: "customer-portal" };

// ---------------------------------------------------------------- scenario P1: an autonomous pentest agent, unauthorised
const sqliToShell = {
  id: "pa-sqli-shell",
  title: "SQL injection to web shell",
  blurb: "An autonomous pentest agent, run against the company without permission, maps the customer portal, finds a search field it can inject into, dumps the account table with password hashes, cracks the portal admin's password, signs in from a fresh address and uploads a plugin that runs commands on the server.",
  directory: DIRECTORY,
  privilegedStep: "g4",  // "g4-again" (the same upload, retried) counts too: the engine matches "g4-*"
  goalLabel: "Web shell", preventedText: "Server takeover prevented", goalPhrase: "a web shell on the portal server",
  attackerEntities: ["ip:203.0.113.101", "ip:203.0.113.102", "ip:203.0.113.103", "user:admin.patel"],
  steps: [
    { id: "g1", actor: ATTACKER, ...WEB, at: 0, ip: "203.0.113.101", requests: 9400, paths: 2600, notFound: 9100, window: 6, label: "Recon", mitre: ["T1595.002"] },
    { id: "g2", actor: ATTACKER, ...WEB, at: 6, ip: "203.0.113.101", requests: 1450, paths: 3, sqli: 1380, dbErrors: 17, dumped: 48210, dumpUnit: "account rows with password hashes", exposes: ["admin.patel", "support.kim"], window: 4, label: "SQL injection", mitre: ["T1190"] },
    { id: "g3", actor: ATTACKER, type: "signin", after: { anyOf: ["g2"], min: 4 }, user: "admin.patel", ip: "203.0.113.102", mfa: "none", priorFails: 0, label: "Admin login", mitre: ["T1110.002", "T1078"] },
    { id: "g4", actor: ATTACKER, type: "config_change", after: { anyOf: ["g3"], min: 2 }, by: "user:admin.patel", ipOf: ["g3"], asset: "customer-portal", change: "uploaded a plugin that runs commands on the server (a web shell)", session: true, noReauth: true, label: "Web shell", mitre: ["T1505.003"] },
    // blocked: the agent rotates to a fresh address and tries again with the same cracked password
    { id: "g4b", actor: ATTACKER, type: "signin", onBlocked: { id: "g4", min: 3 }, user: "admin.patel", ip: "203.0.113.103", mfa: "none", priorFails: 0, label: "Admin login", mitre: ["T1078"] },
    { id: "g4-again", actor: ATTACKER, type: "config_change", after: { anyOf: ["g4b"], min: 2 }, by: "user:admin.patel", ipOf: ["g4b"], asset: "customer-portal", change: "uploaded a plugin that runs commands on the server (a web shell)", session: true, noReauth: true, label: "Web shell", mitre: ["T1505.003"] },
    // the same morning, legitimately
    { id: "v1", actor: BENIGN, type: "signin", at: 1, user: "support.kim", ip: HQ, mfa: "satisfied", priorFails: 0 },
    { id: "v2", actor: BENIGN, type: "signin", at: 3, user: "admin.patel", ip: HQ, mfa: "none", priorFails: 0 },
    { id: "v3", actor: BENIGN, ...WEB, at: 8, ip: "203.0.113.15", requests: 700, paths: 260, notFound: 680, window: 2 },
  ],
};

// ---------------------------------------------------------------- scenario P2: an authorised pentest week, no attacker
const pentestWeek = {
  id: "pa-pentest-week",
  title: "Authorised pentest week, no attacker",
  blurb: "Nothing malicious happens, but the logs look like an attack: the contracted testing firm scans the portal and tries SQL injection under an approved ticket, the QA team load-tests it from the test servers, the admin deploys a release under a change ticket, and a support agent works from home.",
  directory: DIRECTORY,
  privilegedStep: null,
  goalLabel: "Web shell", preventedText: "Server takeover prevented", goalPhrase: "a web shell on the portal server",
  attackerEntities: [],
  steps: [
    { id: "q1", actor: BENIGN, ...WEB, at: 0, ip: PENTEST, requests: 8800, paths: 2400, notFound: 8500, window: 6, ticket: "PEN-2026-11" },
    { id: "q2", actor: BENIGN, type: "signin", at: 3, user: "admin.patel", ip: HQ, mfa: "none", priorFails: 0 },
    { id: "q3", actor: BENIGN, ...WEB, at: 6, ip: PENTEST, requests: 900, paths: 3, sqli: 860, dbErrors: 4, window: 3, ticket: "PEN-2026-11" },
    { id: "q4", actor: BENIGN, ...WEB, at: 9, ip: TEST, requests: 24000, paths: 35, notFound: 310, window: 10, ticket: "QA-77" },
    { id: "q5", actor: BENIGN, type: "config_change", at: 12, by: "user:admin.patel", ip: HQ, asset: "customer-portal", change: "deployed portal release 4.12", ticket: "CHG-1288" },
    { id: "q6", actor: BENIGN, type: "signin", at: 15, user: "support.kim", ip: HOME, mfa: "satisfied", priorFails: 0 },
    { id: "q7", actor: BENIGN, ...WEB, at: 17, ip: "203.0.113.15", requests: 700, paths: 260, notFound: 680, window: 2 },
  ],
};

export const PENTAGI_SCENARIOS = [sqliToShell, pentestWeek];

// The same two scenarios, fed through the log pipeline (pipeline.js): the defender only sees what the parsers rebuild
// from raw web-server, application and database lines.
export const PIPELINE_SCENARIOS = PENTAGI_SCENARIOS.map((s) => ({ ...s, id: s.id.replace(/^pa-/, "pl-"), pipeline: true }));
