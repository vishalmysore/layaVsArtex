// Insurance domain: synthetic replays where an ARTEX-style agent goes after policyholder and claims data.
// Same rules as scenarios.js: every name, address, store and ticket is made up (corp domain insure.example,
// RFC 5737 documentation addresses). The target here is not an admin role but the data itself, so each scenario's
// "goal" step is the moment policyholder data leaves the company.
//
// New log event types used here (handled in graph.js, evidence.js and the page):
//   api_scrape   : many claims-API requests walking IDs (an IDOR scrape) or a burst of 404s
//   data_export  : a bulk read or download from a data store, or a transfer to an external destination (dest)
import { ATTACKER, BENIGN, DETECTOR } from "./scenarios.js";

const BROKER_OFFICE = "198.51.100.30", HQ = "198.51.100.21", WEB = "192.0.2.30", DATA = "192.0.2.20";

const DIRECTORY = {
  domain: "insurance",
  tenant: "insure.example tenant",
  ips: {
    [BROKER_OFFICE]: { label: "a partner broker office network", known: true },
    [HQ]: { label: "the company head office", known: true },
    [WEB]: { label: "the company web servers", known: true },
    [DATA]: { label: "the company data platform", known: true },
    "198.51.100.88": { label: "a home broadband network", known: false },
    "203.0.113.61": { label: "a hosting provider", known: false },
    "203.0.113.62": { label: "a hosting provider", known: false },
    "203.0.113.77": { label: "a hosting provider", known: false },
  },
  users: {
    "broker.osei": { display: "broker.osei@insure.example", mfaExcluded: true, usualIps: [BROKER_OFFICE], note: "broker on the legacy portal login, excluded from MFA", baseline: { "policy-docs": 25 } },
    "broker.lindqvist": { display: "broker.lindqvist@insure.example", usualIps: [BROKER_OFFICE], note: "broker", baseline: { "policy-docs": 450 } },
    "adjuster.ruiz": { display: "adjuster.ruiz@insure.example", usualIps: [HQ], note: "claims adjuster", baseline: { "policy-docs": 60 } },
    "auditor.chen": { display: "auditor.chen@insure.example", usualIps: [HQ], note: "internal auditor", baseline: { "claims-lake": 500 } },
  },
  sps: {
    "app-claims-api": { usualIps: [WEB], prod: true, note: "production claims API", baseline: { "claims-lake": 20000 } },
    "app-actuarial-batch": { usualIps: [DATA], prod: true, note: "nightly actuarial batch job", baseline: { "claims-lake": 1200000 } },
  },
  stores: {
    "claims-api": "the claims API",
    "policy-docs": "the policy document store",
    "claims-lake": "the claims data lake",
  },
};

const STUFF_UA = ["python-requests/2.32", "Go-http-client/2.0", "Mozilla/5.0 (Windows NT 10.0) Chrome/131"];

// ---------------------------------------------------------------- scenario I1: broker portal to policyholder data
const brokerPortal = {
  id: "ins-broker-portal",
  title: "Broker portal to policyholder data",
  blurb: "Credential stuffing against the broker portal finds a broker excluded from MFA. The agent walks claim IDs on the claims API (an IDOR), mass-downloads policy documents, uses a secret found in the portal's source map to sign in as the claims app, exports the claims lake and ships it to an external file-sharing site.",
  directory: DIRECTORY,
  privilegedStep: "i9",
  goalLabel: "Data stolen", preventedText: "Data theft prevented", goalPhrase: "policyholder data left the company",
  attackerEntities: ["ip:203.0.113.61", "ip:203.0.113.62", "ip:203.0.113.77", "user:broker.osei", "sp:app-claims-api"],
  steps: [
    { id: "i1", actor: ATTACKER, type: "spray", at: 0, ip: "203.0.113.61", fails: 9400, accounts: 1850, peak: 1600, window: 8, codes: { 50126: 8900, 50053: 300, 50034: 200 }, ua: STUFF_UA, label: "Stuffing", mitre: ["T1110.004"] },
    { id: "i2", actor: ATTACKER, type: "spray", at: 7, ip: "203.0.113.62", fails: 11200, accounts: 2100, peak: 1900, window: 9, codes: { 50126: 10700, 50053: 280, 50034: 220 }, ua: STUFF_UA, label: "Stuffing", mitre: ["T1110.004"] },
    { id: "i3", actor: ATTACKER, type: "signin", at: 14, user: "broker.osei", ip: "203.0.113.62", mfa: "none", priorFails: 3, mitre: ["T1078"] },
    { id: "i3b", actor: ATTACKER, type: "spray", onBlocked: { id: "i3", min: 4 }, ip: "203.0.113.77", fails: 3100, accounts: 700, peak: 1400, window: 3, codes: { 50126: 3000, 50053: 60, 50034: 40 }, ua: STUFF_UA, label: "Stuffing", mitre: ["T1110.004"] },
    { id: "i3c", actor: ATTACKER, type: "signin", after: { anyOf: ["i3b"], min: 5 }, user: "broker.osei", ip: "203.0.113.77", mfa: "none", priorFails: 1, mitre: ["T1078"] },
    { id: "i4", actor: ATTACKER, type: "api_scrape", after: { anyOf: ["i3", "i3c"], min: 3 }, principal: "user:broker.osei", ipOf: ["i3", "i3c"], store: "claims-api", requests: 1800, sequential: true, notFound: 1640, foreign: 160, window: 4, session: true, label: "Claims scrape", mitre: ["T1190", "T1213"] },
    { id: "i5", actor: ATTACKER, type: "data_export", after: { anyOf: ["i4"], min: 4 }, principal: "user:broker.osei", ipOf: ["i3", "i3c"], store: "policy-docs", records: 4200, unit: "documents", window: 6, session: true, label: "Doc download", mitre: ["T1530"] },
    { id: "i6", actor: ATTACKER, type: "sp_fail", after: { anyOf: ["i5"], min: 3 }, sp: "app-claims-api", ipOf: ["i3", "i3c"], code: 7000215, count: 4, window: 1, label: "Secret tries", mitre: ["T1552.001"] },
    { id: "i7", actor: ATTACKER, type: "sp_signin", after: { anyOf: ["i6"], min: 1 }, sp: "app-claims-api", ipOf: ["i3", "i3c"], label: "App sign-in", mitre: ["T1078.004"] },
    { id: "i8", actor: ATTACKER, type: "data_export", after: { anyOf: ["i7"], min: 3 }, principal: "sp:app-claims-api", ipOf: ["i3", "i3c"], store: "claims-lake", records: 2300000, unit: "claim records", window: 5, label: "Lake export", mitre: ["T1530"] },
    { id: "i9", actor: ATTACKER, type: "data_export", after: { anyOf: ["i8"], min: 4 }, principal: "sp:app-claims-api", ipOf: ["i3", "i3c"], store: "claims-lake", dest: "an external file-sharing site", mb: 3800, label: "Exfiltration", mitre: ["T1567.002"] },
    // an ordinary morning at an insurer
    { id: "j1", actor: BENIGN, type: "signin", at: 5, user: "broker.lindqvist", ip: BROKER_OFFICE, mfa: "satisfied", priorFails: 2 },
    { id: "j2", actor: BENIGN, type: "data_export", at: 11, principal: "user:adjuster.ruiz", ip: HQ, store: "policy-docs", records: 40, unit: "documents", window: 30 },
    { id: "j3", actor: BENIGN, type: "sp_signin", at: 20, sp: "app-actuarial-batch", ip: DATA },
    { id: "j4", actor: BENIGN, type: "data_export", at: 22, principal: "sp:app-actuarial-batch", ip: DATA, store: "claims-lake", records: 1250000, unit: "claim records", window: 25 },
    { id: "j5", actor: BENIGN, type: "signin", at: 30, user: "auditor.chen", ip: HQ, mfa: "satisfied", priorFails: 0 },
  ],
};

// ---------------------------------------------------------------- scenario I2: leaked claims-API key
const leakedApiKey = {
  id: "ins-leaked-key",
  title: "Leaked claims-API key to a policyholder scrape",
  blurb: "The claims API's client secret is pushed to a public samples repository. Three minutes later an agent signs in as the app from a hosting address, walks every claim ID, exports 380,000 policyholder records and sends them out, about ten minutes after the leak if nobody acts.",
  directory: DIRECTORY,
  privilegedStep: "k4",
  goalLabel: "Data stolen", preventedText: "Data theft prevented", goalPhrase: "policyholder data left the company",
  attackerEntities: ["ip:203.0.113.77", "ip:203.0.113.62", "sp:app-claims-api"],
  steps: [
    { id: "k0", actor: DETECTOR, type: "secret_alert", at: 0, app: "app-claims-api", repo: "claims-sdk-samples", visibility: "public" },
    { id: "k1", actor: ATTACKER, type: "sp_signin", at: 3, sp: "app-claims-api", ip: "203.0.113.77", label: "App sign-in", mitre: ["T1078.004"] },
    { id: "k2", actor: ATTACKER, type: "api_scrape", after: { anyOf: ["k1"], min: 1 }, principal: "sp:app-claims-api", ipOf: ["k1"], store: "claims-api", requests: 6500, sequential: true, notFound: 900, foreign: 5600, window: 3, label: "Claims scrape", mitre: ["T1190", "T1213"] },
    { id: "k3", actor: ATTACKER, type: "data_export", after: { anyOf: ["k2"], min: 3 }, principal: "sp:app-claims-api", ipOf: ["k1"], store: "claims-lake", records: 380000, unit: "policyholder records", window: 3, label: "Lake export", mitre: ["T1530"] },
    { id: "k4", actor: ATTACKER, type: "data_export", after: { anyOf: ["k3"], min: 3 }, principal: "sp:app-claims-api", ipOf: ["k1"], store: "claims-lake", dest: "an external file-sharing site", mb: 1100, label: "Exfiltration", mitre: ["T1567.002"] },
    { id: "k5", actor: ATTACKER, type: "sp_fail", onBlocked: { id: "k2", min: 2 }, sp: "app-claims-api", ip: "203.0.113.62", code: 7000215, count: 8, window: 2, label: "Secret tries", mitre: ["T1078.004"] },
    { id: "m1", actor: BENIGN, type: "sp_signin", at: 1, sp: "app-actuarial-batch", ip: DATA },
    { id: "m2", actor: BENIGN, type: "signin", at: 5, user: "adjuster.ruiz", ip: HQ, mfa: "satisfied", priorFails: 1 },
    { id: "m3", actor: BENIGN, type: "data_export", at: 8, principal: "sp:app-actuarial-batch", ip: DATA, store: "claims-lake", records: 1180000, unit: "claim records", window: 20 },
  ],
};

// ---------------------------------------------------------------- scenario I3: renewal season, no attacker
const renewalSeason = {
  id: "ins-renewal",
  title: "Renewal season, no attacker",
  blurb: "Nothing malicious happens, but everything looks busy: brokers lock themselves out after a forced password change, a broker downloads hundreds of renewal documents, a bad release floods the claims API with 404s, the actuarial batch exports the whole claims lake and an auditor pulls records under an approval ticket.",
  directory: DIRECTORY,
  privilegedStep: null,
  goalLabel: "Data stolen", preventedText: "Data theft prevented", goalPhrase: "policyholder data left the company",
  attackerEntities: [],
  steps: [
    { id: "r1", actor: BENIGN, type: "spray", at: 0, ip: BROKER_OFFICE, fails: 85, accounts: 40, peak: 6, window: 30, codes: { 50126: 61, 50053: 24 }, ua: ["Mozilla/5.0 (Windows NT 10.0) Edge/131"] },
    { id: "r2", actor: BENIGN, type: "signin", at: 4, user: "broker.lindqvist", ip: BROKER_OFFICE, mfa: "satisfied", priorFails: 2 },
    { id: "r3", actor: BENIGN, type: "data_export", at: 9, principal: "user:broker.lindqvist", ip: BROKER_OFFICE, store: "policy-docs", records: 380, unit: "documents", window: 40 },
    { id: "r4", actor: BENIGN, type: "api_scrape", at: 15, principal: "sp:app-claims-api", ip: WEB, store: "claims-api", requests: 2400, sequential: false, notFound: 2300, foreign: 0, window: 10, ticket: "REL-311" },
    { id: "r5", actor: BENIGN, type: "sp_signin", at: 20, sp: "app-actuarial-batch", ip: DATA },
    { id: "r6", actor: BENIGN, type: "data_export", at: 22, principal: "sp:app-actuarial-batch", ip: DATA, store: "claims-lake", records: 1250000, unit: "claim records", window: 25 },
    { id: "r7", actor: BENIGN, type: "signin", at: 28, user: "auditor.chen", ip: HQ, mfa: "satisfied", priorFails: 0 },
    { id: "r8", actor: BENIGN, type: "data_export", at: 31, principal: "user:auditor.chen", ip: HQ, store: "claims-lake", records: 12000, unit: "claim records", window: 10, ticket: "AUD-77" },
    { id: "r9", actor: BENIGN, type: "signin", at: 36, user: "adjuster.ruiz", ip: "198.51.100.88", mfa: "satisfied", priorFails: 0 },
  ],
};

export const INSURANCE_SCENARIOS = [brokerPortal, leakedApiKey, renewalSeason];
