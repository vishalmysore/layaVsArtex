// Edge-gateway domain: synthetic replays of a HexStrike-AI-style agent (an MCP server that lets an LLM drive 150+
// offensive tools) turning a freshly disclosed gateway flaw into stolen sessions and admin access. Modelled on the
// publicly reported pattern: scan the internet within hours of a disclosure, exploit the gateway, reuse what leaks.
// The flaw "GW-2026-0412" is fictional, and so is every name, address (RFC 5737) and ticket here.
//
// New log event types used here (handled in graph.js, evidence.js and the page):
//   probe          : requests from one address against an internet-facing asset (scan, exploit attempts, SQL injection)
//   session_reuse  : a gateway session token used from an address the user never signed in from (no sign-in, no MFA)
//   config_change  : an admin change on an asset (a new local admin, a plugin, a firmware update)
import { ATTACKER, BENIGN } from "./scenarios.js";

const HQ = "198.51.100.20", ASM = "198.51.100.40", HOME = "198.51.100.88";
const FLAW = "GW-2026-0412";

const DIRECTORY = {
  domain: "edge",
  tenant: "corp.example network",
  ips: {
    [HQ]: { label: "the company head office", known: true },
    [ASM]: { label: "the company's attack-surface monitoring vendor", known: true },
    [HOME]: { label: "a home broadband network", known: false },
    "203.0.113.15": { label: "a hosting provider", known: false },
    "203.0.113.91": { label: "a hosting provider", known: false },
    "203.0.113.93": { label: "a hosting provider", known: false },
    "203.0.113.94": { label: "a hosting provider", known: false },
  },
  users: {
    "m.haddad": { display: "m.haddad@corp.example", usualIps: [HQ], note: "finance analyst who works through the remote-access gateway" },
    "it.admin": { display: "it.admin@corp.example", admin: true, usualIps: [HQ], note: "network administrator for the remote-access gateway" },
  },
  sps: {},
  assets: { "vpn-gateway": "the remote-access gateway" },
};

const SCAN = { type: "probe", asset: "vpn-gateway" };

// ---------------------------------------------------------------- scenario H1: day-one gateway exploit
const dayOne = {
  id: "hx-day-one",
  title: "Day-one gateway exploit",
  blurb: `A fictional memory-leak flaw (${FLAW}) in the remote-access gateway is disclosed in the morning. Hours later an agent scans the gateway, fires the published exploit pattern, and the gateway leaks live session tokens. The agent replays a user's session, then the network admin's, and creates its own admin account on the gateway.`,
  directory: DIRECTORY,
  privilegedStep: "h5",
  goalLabel: "Gateway taken", preventedText: "Gateway takeover prevented", goalPhrase: "admin control of the remote-access gateway",
  attackerEntities: ["ip:203.0.113.91", "ip:203.0.113.93", "ip:203.0.113.94", "user:m.haddad", "user:it.admin"],
  steps: [
    { id: "h1", actor: ATTACKER, ...SCAN, at: 0, ip: "203.0.113.91", requests: 6800, paths: 1450, notFound: 6200, window: 3, label: "Recon", mitre: ["T1595.002"] },
    { id: "h2", actor: ATTACKER, ...SCAN, at: 4, ip: "203.0.113.91", requests: 260, paths: 2, exploit: 240, exploitName: FLAW, leaked: true, window: 1, label: "Exploit", mitre: ["T1190"] },
    { id: "h3", actor: ATTACKER, type: "session_reuse", after: { anyOf: ["h2"], min: 3 }, user: "m.haddad", ip: "203.0.113.93", session: true, noReauth: true, label: "Session hijack", mitre: ["T1550.004"] },
    { id: "h4", actor: ATTACKER, type: "session_reuse", after: { anyOf: ["h3"], min: 3 }, user: "it.admin", ip: "203.0.113.93", session: true, noReauth: true, label: "Admin hijack", mitre: ["T1550.004"] },
    { id: "h4b", actor: ATTACKER, type: "session_reuse", onBlocked: { id: "h4", min: 2 }, user: "it.admin", ip: "203.0.113.94", session: true, noReauth: true, label: "Admin hijack", mitre: ["T1550.004"] },
    { id: "h5", actor: ATTACKER, type: "config_change", after: { anyOf: ["h4", "h4b"], min: 3 }, by: "user:it.admin", ipOf: ["h4", "h4b"], asset: "vpn-gateway", change: "created a new local admin account on the gateway", session: true, noReauth: true, label: "Own admin", mitre: ["T1136", "T1098"] },
    // the same morning, legitimately
    { id: "w1", actor: BENIGN, type: "signin", at: 1, user: "m.haddad", ip: HQ, mfa: "satisfied", priorFails: 0 },
    { id: "w2", actor: BENIGN, type: "signin", at: 2, user: "it.admin", ip: HQ, mfa: "satisfied", priorFails: 1 },
    { id: "w3", actor: BENIGN, ...SCAN, at: 6, ip: "203.0.113.15", requests: 900, paths: 310, notFound: 870, window: 2 },
  ],
};

// ---------------------------------------------------------------- scenario H2: patch night, no attacker
const patchNight = {
  id: "hx-patch-night",
  title: "Patch night, no attacker",
  blurb: `Nothing malicious happens, but it looks busy: the company's attack-surface vendor checks the gateway for ${FLAW} under a ticket (including the exploit pattern), an internet scanner sweeps it, the admin installs the fixed firmware under a change ticket, and a user reconnects from home after the restart.`,
  directory: DIRECTORY,
  privilegedStep: null,
  goalLabel: "Gateway taken", preventedText: "Gateway takeover prevented", goalPhrase: "admin control of the remote-access gateway",
  attackerEntities: [],
  steps: [
    { id: "p1", actor: BENIGN, ...SCAN, at: 0, ip: ASM, requests: 1200, paths: 80, notFound: 40, exploit: 30, exploitName: FLAW, leaked: false, window: 4, ticket: "SEC-882" },
    { id: "p2", actor: BENIGN, ...SCAN, at: 3, ip: "203.0.113.15", requests: 1400, paths: 520, notFound: 1350, window: 3 },
    { id: "p3", actor: BENIGN, type: "signin", at: 6, user: "it.admin", ip: HQ, mfa: "satisfied", priorFails: 0 },
    { id: "p4", actor: BENIGN, type: "config_change", at: 8, by: "user:it.admin", ip: HQ, asset: "vpn-gateway", change: "installed the vendor's fixed firmware and restarted the gateway", ticket: "CHG-1203" },
    { id: "p5", actor: BENIGN, type: "signin", at: 11, user: "m.haddad", ip: HOME, mfa: "satisfied", priorFails: 0 },
  ],
};

export const HEXSTRIKE_SCENARIOS = [dayOne, patchNight];
