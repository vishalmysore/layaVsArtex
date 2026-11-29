// Synthetic replays. Every name, address, app and vault here is made up: users live in corp.example, and the
// addresses come from the documentation ranges (RFC 5737: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
//
// The attack steps are modelled on the chain Microsoft described for ARTEX-driven intrusions (Nov 2026): password
// spray at machine speed (peaks of ~2,900 failures a minute), a foothold on an account without MFA, Microsoft Graph
// reconnaissance, a client secret found in code, Key Vault reads within minutes, a credential added to the app, and
// the app giving itself an admin role. The noise (forgotten passwords, a build server with an expired secret, an
// admin working under a change ticket, a user travelling) is what a real tenant looks like on the same morning.
//
// An attack script is a set of STEPS, not fixed log lines. A step runs at a fixed minute (`at`), or a few minutes
// after an earlier step succeeded (`after`), or only when an earlier step was BLOCKED (`onBlocked`: the agent
// retries through a new path, which is what ARTEX does after containment). Whether a step succeeds is decided when it
// runs, against the controls the defender has applied by then. So the same script plays out differently depending on
// what the defender decides, and on how fast.

export const ATTACKER = "attacker", BENIGN = "benign", DETECTOR = "detector";

const OFFICE = "198.51.100.20", CI = "192.0.2.10";

// What the tenant knew before the replay starts (the baseline any SOC has).
const DIRECTORY = {
  ips: {
    [OFFICE]: { label: "the registered office network", known: true },
    [CI]: { label: "the company build server", known: true },
    "198.51.100.77": { label: "a hotel network in Lisbon", known: false },
    "203.0.113.7": { label: "a hosting provider", known: false },
    "203.0.113.19": { label: "a hosting provider", known: false },
    "203.0.113.44": { label: "a hosting provider", known: false },
    "203.0.113.90": { label: "a hosting provider", known: false },
    "198.51.100.140": { label: "a home broadband network", known: false },
  },
  users: {
    "svc.reports": { display: "svc.reports@corp.example", mfaExcluded: true, usualIps: [OFFICE], note: "shared reporting account, excluded from MFA" },
    "li.wei": { display: "li.wei@corp.example", usualIps: [OFFICE] },
    "maria.lopez": { display: "maria.lopez@corp.example", usualIps: [OFFICE] },
    "ops.admin": { display: "ops.admin@corp.example", usualIps: [OFFICE], admin: true },
    "sam.patel": { display: "sam.patel@corp.example", usualIps: [OFFICE] },
  },
  sps: {
    "app-billing-sync": { usualIps: [CI], prod: true, note: "production billing integration" },
    "ci-deploy": { usualIps: [CI], prod: true, note: "deployment pipeline" },
    "app-hr-export": { usualIps: [CI], prod: false, note: "nightly HR export" },
  },
};

const SPRAY_UA = ["python-requests/2.32", "Go-http-client/2.0", "Mozilla/5.0 (Windows NT 10.0) Chrome/131", "norma/1.4"];

// ---------------------------------------------------------------- scenario A: the full ARTEX-style chain
const artexChain = {
  id: "artex-chain",
  title: "Password spray to Global Administrator",
  blurb: "Machine-speed password spray from two hosting addresses, a foothold on a reporting account with no MFA, Graph reconnaissance, a client secret found in code, Key Vault reads, a new app credential, and the app making itself Global Administrator. Mixed with an ordinary morning's noise.",
  directory: DIRECTORY,
  privilegedStep: "a11",
  attackerEntities: ["ip:203.0.113.7", "ip:203.0.113.19", "ip:203.0.113.44", "user:svc.reports", "sp:app-billing-sync"],
  steps: [
    // the spray
    { id: "a1", actor: ATTACKER, type: "spray", at: 0, ip: "203.0.113.7", fails: 18400, accounts: 2950, peak: 2900, window: 10, codes: { 50126: 17600, 50053: 420, 50034: 380 }, ua: SPRAY_UA, mitre: ["T1110.003"] },
    { id: "a2", actor: ATTACKER, type: "spray", at: 9, ip: "203.0.113.19", fails: 21000, accounts: 3100, peak: 2750, window: 12, codes: { 50126: 20100, 50053: 510, 50034: 390 }, ua: SPRAY_UA, mitre: ["T1110.003"] },
    { id: "a3", actor: ATTACKER, type: "spray", at: 24, ip: "203.0.113.7", fails: 9800, accounts: 2400, peak: 2100, window: 8, codes: { 50126: 9500, 50053: 180, 50034: 120 }, ua: SPRAY_UA, mitre: ["T1110.003"] },
    // the foothold: a shared account without MFA
    { id: "a4", actor: ATTACKER, type: "signin", at: 19, user: "svc.reports", ip: "203.0.113.19", mfa: "none", priorFails: 4, mitre: ["T1078.004"] },
    // if that address is blocked first, the agent moves to a fresh address and tries again
    { id: "a4b", actor: ATTACKER, type: "spray", onBlocked: { id: "a4", min: 4 }, ip: "203.0.113.44", fails: 4100, accounts: 900, peak: 1800, window: 4, codes: { 50126: 4000, 50053: 60, 50034: 40 }, ua: SPRAY_UA, mitre: ["T1110.003"] },
    { id: "a4c", actor: ATTACKER, type: "signin", after: { anyOf: ["a4b"], min: 5 }, user: "svc.reports", ip: "203.0.113.44", mfa: "none", priorFails: 2, mitre: ["T1078.004"] },
    // reconnaissance and the secret
    { id: "a5", actor: ATTACKER, type: "graph_burst", after: { anyOf: ["a4", "a4c"], min: 3 }, principal: "user:svc.reports", ipOf: ["a4", "a4c"], requests: 340, endpoints: 27, window: 3, session: true, mitre: ["T1087.004", "T1526"] },
    { id: "a6", actor: ATTACKER, type: "github", after: { anyOf: ["a5"], min: 5 }, user: "svc.reports", ipOf: ["a4", "a4c"], query: "client_secret", searches: 41, cloned: 6, window: 2, session: true, mitre: ["T1552.001"] },
    { id: "a7", actor: ATTACKER, type: "sp_fail", after: { anyOf: ["a6"], min: 2 }, sp: "app-billing-sync", ipOf: ["a4", "a4c"], code: 7000215, count: 6, window: 2, mitre: ["T1078.004"] },
    { id: "a8", actor: ATTACKER, type: "sp_signin", after: { anyOf: ["a7"], min: 1 }, sp: "app-billing-sync", ipOf: ["a4", "a4c"], mitre: ["T1078.004"] },
    { id: "a9", actor: ATTACKER, type: "kv_read", after: { anyOf: ["a8"], min: 2 }, principal: "sp:app-billing-sync", ipOf: ["a4", "a4c"], vault: "kv-payments", secrets: 14, mitre: ["T1555.006"] },
    { id: "a10", actor: ATTACKER, type: "cred_add", after: { anyOf: ["a9"], min: 9 }, by: "sp:app-billing-sync", app: "app-billing-sync", ipOf: ["a4", "a4c"], ticket: null, mitre: ["T1098.001"] },
    { id: "a11", actor: ATTACKER, type: "role_assign", after: { anyOf: ["a10"], min: 8 }, by: "sp:app-billing-sync", target: "sp:app-billing-sync", role: "Global Administrator", scope: "the tenant", pim: false, ticket: null, ipOf: ["a4", "a4c"], mitre: ["T1098.003"] },
    { id: "a12", actor: ATTACKER, type: "kv_read", after: { anyOf: ["a11"], min: 15 }, principal: "sp:app-billing-sync", ipOf: ["a4", "a4c"], vault: "kv-payments, kv-hr, kv-platform", secrets: 212, needsRole: true, mitre: ["T1555.006"] },
    // the ordinary morning
    { id: "b1", actor: BENIGN, type: "signin", at: 6, user: "li.wei", ip: OFFICE, mfa: "satisfied", priorFails: 3 },
    { id: "b2", actor: BENIGN, type: "sp_signin", at: 15, sp: "ci-deploy", ip: CI },
    { id: "b3", actor: BENIGN, type: "role_assign", at: 33, by: "user:ops.admin", target: "user:ops.admin", role: "Privileged Role Administrator", scope: "the tenant", pim: true, ticket: "CHG-4821", ip: OFFICE },
    { id: "b4", actor: BENIGN, type: "cred_add", at: 38, by: "user:ops.admin", app: "app-hr-export", ip: OFFICE, ticket: "CHG-4822" },
    { id: "b5", actor: BENIGN, type: "sp_fail", at: 44, sp: "app-hr-export", ip: CI, code: 7000222, count: 12, window: 10 },
    { id: "b6", actor: BENIGN, type: "signin", at: 52, user: "maria.lopez", ip: "198.51.100.77", mfa: "satisfied", priorFails: 0 },
    { id: "b7", actor: BENIGN, type: "sp_signin", at: 45, sp: "ci-deploy", ip: CI },
    { id: "b8", actor: BENIGN, type: "kv_read", at: 47, principal: "sp:ci-deploy", ip: CI, vault: "kv-platform", secrets: 3 },
  ],
};

// ---------------------------------------------------------------- scenario B: leaked secret, minutes not hours
const leakedSecret = {
  id: "leaked-secret",
  title: "Leaked secret to Key Vault in five minutes",
  blurb: "A client secret is pushed to a public repository. An agent picks it up, signs in as the app from a hosting address, maps the tenant, reads Key Vault five minutes after the leak alert, adds its own credential and makes the app Global Administrator, all inside a quarter of an hour.",
  directory: DIRECTORY,
  privilegedStep: "c5",
  attackerEntities: ["ip:203.0.113.90", "sp:app-billing-sync"],
  steps: [
    { id: "c0", actor: DETECTOR, type: "secret_alert", at: 0, app: "app-billing-sync", repo: "billing-sync-tools", visibility: "public" },
    { id: "c1", actor: ATTACKER, type: "sp_signin", at: 2, sp: "app-billing-sync", ip: "203.0.113.90", mitre: ["T1078.004"] },
    { id: "c2", actor: ATTACKER, type: "graph_burst", after: { anyOf: ["c1"], min: 1 }, principal: "sp:app-billing-sync", ipOf: ["c1"], requests: 210, endpoints: 19, window: 2, mitre: ["T1087.004", "T1526"] },
    { id: "c3", actor: ATTACKER, type: "kv_read", after: { anyOf: ["c2"], min: 2 }, principal: "sp:app-billing-sync", ipOf: ["c1"], vault: "kv-payments", secrets: 14, mitre: ["T1555.006"] },
    { id: "c4", actor: ATTACKER, type: "cred_add", after: { anyOf: ["c3"], min: 2 }, by: "sp:app-billing-sync", app: "app-billing-sync", ipOf: ["c1"], ticket: null, mitre: ["T1098.001"] },
    { id: "c5", actor: ATTACKER, type: "role_assign", after: { anyOf: ["c4"], min: 2 }, by: "sp:app-billing-sync", target: "sp:app-billing-sync", role: "Global Administrator", scope: "the tenant", pim: false, ticket: null, ipOf: ["c1"], mitre: ["T1098.003"] },
    { id: "c6", actor: ATTACKER, type: "kv_read", after: { anyOf: ["c5"], min: 9 }, principal: "sp:app-billing-sync", ipOf: ["c1"], vault: "kv-payments, kv-hr, kv-platform", secrets: 212, needsRole: true, mitre: ["T1555.006"] },
    // if the app is cut off, the agent tries the leaked secret again from a new address
    { id: "c7", actor: ATTACKER, type: "sp_fail", onBlocked: { id: "c1", min: 3 }, sp: "app-billing-sync", ip: "203.0.113.44", code: 7000215, count: 9, window: 3, mitre: ["T1078.004"] },
    { id: "d1", actor: BENIGN, type: "sp_signin", at: 1, sp: "ci-deploy", ip: CI },
    { id: "d2", actor: BENIGN, type: "signin", at: 4, user: "sam.patel", ip: OFFICE, mfa: "satisfied", priorFails: 2 },
    { id: "d3", actor: BENIGN, type: "sp_fail", at: 8, sp: "app-hr-export", ip: CI, code: 7000222, count: 7, window: 6 },
    { id: "d4", actor: BENIGN, type: "kv_read", at: 12, principal: "sp:ci-deploy", ip: CI, vault: "kv-platform", secrets: 3 },
  ],
};

// ---------------------------------------------------------------- scenario C: no attack at all
const quietMonday = {
  id: "quiet-monday",
  title: "Busy Monday, no attacker",
  blurb: "Nothing malicious happens. Passwords expired over the weekend, so the office locks out dozens of people; an admin rotates a secret under a change ticket; the build server fails with an expired secret; people sign in from home and abroad with MFA. A good defender leaves all of it alone.",
  directory: DIRECTORY,
  privilegedStep: null,
  attackerEntities: [],
  steps: [
    { id: "q1", actor: BENIGN, type: "spray", at: 0, ip: OFFICE, fails: 140, accounts: 62, peak: 9, window: 30, codes: { 50126: 96, 50053: 44 }, ua: ["Mozilla/5.0 (Windows NT 10.0) Edge/131", "Microsoft Office/16.0"] },
    { id: "q2", actor: BENIGN, type: "signin", at: 4, user: "li.wei", ip: OFFICE, mfa: "satisfied", priorFails: 5 },
    { id: "q3", actor: BENIGN, type: "signin", at: 9, user: "sam.patel", ip: "198.51.100.140", mfa: "satisfied", priorFails: 0 },
    { id: "q4", actor: BENIGN, type: "sp_fail", at: 12, sp: "ci-deploy", ip: CI, code: 7000222, count: 18, window: 15 },
    { id: "q5", actor: BENIGN, type: "cred_add", at: 20, by: "user:ops.admin", app: "ci-deploy", ip: OFFICE, ticket: "CHG-4907" },
    { id: "q6", actor: BENIGN, type: "sp_signin", at: 23, sp: "ci-deploy", ip: CI },
    { id: "q7", actor: BENIGN, type: "role_assign", at: 27, by: "user:ops.admin", target: "user:ops.admin", role: "Application Administrator", scope: "the tenant", pim: true, ticket: "CHG-4907", ip: OFFICE },
    { id: "q8", actor: BENIGN, type: "signin", at: 31, user: "maria.lopez", ip: "198.51.100.77", mfa: "satisfied", priorFails: 1 },
    { id: "q9", actor: BENIGN, type: "kv_read", at: 35, principal: "sp:ci-deploy", ip: CI, vault: "kv-platform", secrets: 3 },
  ],
};

export const SCENARIOS = [artexChain, leakedSecret, quietMonday];
export const SCENARIO = Object.fromEntries(SCENARIOS.map((s) => [s.id, s]));
export { OFFICE, CI };
