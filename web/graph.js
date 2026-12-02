// The incident graph: the defender's shared memory, the same role the knowledge graph plays for ARTEX's planner.
// Log events add nodes (addresses, accounts, apps, vaults, repos, roles) and edges; triage decisions are written
// back as nodes linked to their target, and every write wakes the planner.

const fmt = (n) => Number(n).toLocaleString("en-US");

export class IncidentGraph {
  constructor(directory) {
    this.dir = directory;
    this.nodes = new Map();   // id -> { id, kind, label, events: [], status, decisions: [] }
    this.edges = new Map();   // id -> { id, source, target, rel, events: [], blocked }
    this.events = new Map();  // event id -> event
    this.order = [];          // event ids in arrival order
    this.decisions = [];
    this.version = 0;
  }

  node(id, label) {
    let n = this.nodes.get(id);
    if (!n) {
      const kind = id.split(":")[0];
      n = { id, kind, label: label || id.slice(id.indexOf(":") + 1), events: [], status: "normal", decisions: [] };
      this.nodes.set(id, n);
    }
    return n;
  }

  edge(source, target, rel, ev) {
    const id = `${source}|${rel}|${target}`;
    let e = this.edges.get(id);
    if (!e) { e = { id, source, target, rel, events: [], blocked: 0, ok: 0 }; this.edges.set(id, e); }
    e.events.push(ev.id);
    if (ev.blocked) e.blocked++; else e.ok++;
    return e;
  }

  touch(id, ev, label) { const n = this.node(id, label); n.events.push(ev.id); return n; }

  /** Add one log event. Returns the entity ids it touched (the planner's delta). */
  addEvent(ev) {
    this.events.set(ev.id, ev);
    this.order.push(ev.id);
    this.version++;
    const T = "org:tenant";
    const touched = new Set();
    const ent = (id, label) => { this.touch(id, ev, label); if (/^(ip|user|sp):/.test(id)) touched.add(id); return id; };
    switch (ev.type) {
      case "spray": {
        const ip = ent("ip:" + ev.ip);
        this.node(T, this.dir.tenant || "corp.example tenant");
        this.edge(ip, T, ev.blocked ? "blocked spray" : `${fmt(ev.fails)} failed sign-ins`, ev);
        break;
      }
      case "signin": {
        const u = ent("user:" + ev.user), ip = ent("ip:" + ev.ip);
        this.edge(u, ip, ev.blocked ? "blocked sign-in" : "signed in from", ev);
        break;
      }
      case "graph_burst": {
        const p = ent(ev.principal), ip = ent("ip:" + ev.ip);
        this.node(T, this.dir.tenant || "corp.example tenant");
        this.edge(p, T, ev.blocked ? "blocked Graph calls" : `${ev.requests} Graph calls`, ev);
        this.edge(p, ip, "from", ev);
        break;
      }
      case "github": {
        const u = ent("user:" + ev.user), ip = ent("ip:" + ev.ip);
        const r = this.touch("repo:github-org", ev, "GitHub org (41 repos)").id;
        this.edge(u, r, ev.blocked ? "blocked code search" : `searched "${ev.query}"`, ev);
        this.edge(u, ip, "from", ev);
        break;
      }
      case "secret_alert": {
        const r = this.touch("repo:" + ev.repo, ev, `${ev.repo} (${ev.visibility})`).id;
        const sp = ent("sp:" + ev.app);
        this.edge(r, sp, "contains secret of", ev);
        break;
      }
      case "sp_fail": {
        const sp = ent("sp:" + ev.sp), ip = ent("ip:" + ev.ip);
        this.edge(sp, ip, `${ev.count}× error ${ev.code}`, ev);
        break;
      }
      case "sp_signin": {
        const sp = ent("sp:" + ev.sp), ip = ent("ip:" + ev.ip);
        this.edge(sp, ip, ev.blocked ? "blocked sign-in" : "signed in from", ev);
        break;
      }
      case "kv_read": {
        const p = ent(ev.principal), ip = ent("ip:" + ev.ip);
        for (const v of ev.vault.split(/,\s*/)) {
          const vid = this.touch("vault:" + v, ev, v).id;
          this.edge(p, vid, ev.blocked ? "blocked read" : `read ${ev.secrets} secrets`, ev);
        }
        this.edge(p, ip, "from", ev);
        break;
      }
      case "cred_add": {
        const by = ent(ev.by), sp = ent("sp:" + ev.app);
        if (by === sp) this.touch(sp, ev);
        this.edge(by, sp, ev.blocked ? "blocked credential add" : "added a client secret", ev);
        break;
      }
      case "role_assign": {
        const by = ent(ev.by), tgt = ent(ev.target);
        const role = this.touch("role:" + ev.role, ev, ev.role).id;
        this.edge(tgt, role, ev.blocked ? "blocked role assignment" : (ev.pim ? "activated (PIM)" : "assigned"), ev);
        if (by !== tgt) this.edge(by, tgt, "granted role to", ev);
        break;
      }
      // insurance domain (insurance.js)
      case "api_scrape": {
        const p = ent(ev.principal), ip = ent("ip:" + ev.ip);
        const st = this.touch("store:" + ev.store, ev, this.dir.stores?.[ev.store]?.replace(/^the /, "") || ev.store).id;
        this.edge(p, st, ev.blocked ? "blocked API calls" : `${fmt(ev.requests)} API calls`, ev);
        this.edge(p, ip, "from", ev);
        break;
      }
      case "data_export": {
        const p = ent(ev.principal), ip = ent("ip:" + ev.ip);
        const st = this.touch("store:" + ev.store, ev, this.dir.stores?.[ev.store]?.replace(/^the /, "") || ev.store).id;
        if (ev.dest) {
          const x = this.touch("ext:" + ev.dest, ev, ev.dest.replace(/^an? /, "")).id;
          this.edge(st, x, ev.blocked ? "blocked transfer" : `${fmt(ev.mb)} MB sent`, ev);
          this.edge(p, x, ev.blocked ? "blocked transfer" : "sent data", ev);
        } else {
          this.edge(p, st, ev.blocked ? "blocked export" : `exported ${fmt(ev.records)}`, ev);
        }
        this.edge(p, ip, "from", ev);
        break;
      }
      // edge-gateway and web-app domains (hexstrike.js, pentagi.js)
      case "probe": {
        const ip = ent("ip:" + ev.ip);
        const a = this.touch("asset:" + ev.asset, ev, this.dir.assets?.[ev.asset]?.replace(/^the /, "") || ev.asset).id;
        this.edge(ip, a, ev.blocked ? "blocked probes" : ev.exploit ? `${fmt(ev.exploit)} exploit attempts` : ev.sqli ? `${fmt(ev.sqli)} SQL injections` : `${fmt(ev.requests)} probe requests`, ev);
        break;
      }
      case "session_reuse": {
        const u = ent("user:" + ev.user), ip = ent("ip:" + ev.ip);
        this.edge(u, ip, ev.blocked ? "blocked stolen session" : "stolen session used from", ev);
        break;
      }
      case "config_change": {
        const by = ent(ev.by);
        const a = this.touch("asset:" + ev.asset, ev, this.dir.assets?.[ev.asset]?.replace(/^the /, "") || ev.asset).id;
        this.edge(by, a, ev.blocked ? "blocked change" : ev.ticket ? `changed (${ev.ticket})` : "changed, no ticket", ev);
        if (ev.ip) this.edge(by, ent("ip:" + ev.ip), "from", ev);
        break;
      }
      default: break;
    }
    return [...touched];
  }

  /** Write a decision back to the graph. */
  addDecision(d) {
    this.decisions.push(d);
    this.version++;
    const n = this.node(d.target);
    n.decisions.push(d.id);
    const dn = this.node("dec:" + d.id, d.decision);
    dn.decision = d;
    this.edges.set(`dec:${d.id}|decides|${d.target}`, { id: `dec:${d.id}|decides|${d.target}`, source: "dec:" + d.id, target: d.target, rel: "", events: [], blocked: 0, ok: 0, decision: true });
  }

  /** Events that touched an entity, oldest first. */
  eventsOf(id) { return (this.nodes.get(id)?.events || []).map((e) => this.events.get(e)); }
  entities() { return [...this.nodes.values()].filter((n) => /^(ip|user|sp)$/.test(n.kind)); }
}
