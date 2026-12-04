import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { Replay, RUN_DEFAULTS } from "../web/engine.js";
import { PENTAGI_SCENARIOS, PIPELINE_SCENARIOS } from "../web/pentagi.js";
import { LogPipeline, PARSERS, renderRaw, seeded } from "../web/pipeline.js";
import { layaKey, s2Key } from "../web/keys.js";

const rec = JSON.parse(fs.readFileSync(new URL("../web/recorded.json", import.meta.url), "utf8"));
const models = {
  laya: async (state, q) => { const r = rec.laya[layaKey(state, q)]; return r ? { ...r, recorded: true } : null; },
  s2: async (sys, prompt) => { const m = rec.meta?.s2; const r = m && rec.s2[s2Key(m, prompt)]; return r ? { ...r, recorded: true } : null; },
};
const strip = (ev) => Object.fromEntries(Object.entries(ev).filter(([k]) => k !== "id"));

test("pipeline: for any log seed, every event rebuilt from raw lines equals the scenario's own event", async () => {
  for (const seed of [1, 2, 3, 42, 777, 2026, 90210, 123456789]) for (const [i, scn] of PIPELINE_SCENARIOS.entries()) {
    const direct = new Replay(PENTAGI_SCENARIOS[i], models, { ...RUN_DEFAULTS });
    const piped = new Replay(scn, models, { ...RUN_DEFAULTS, logSeed: seed });
    const a = await direct.run(), b = await piped.run();
    const ea = [...direct.g.events.values()], eb = [...piped.g.events.values()];
    assert.equal(eb.length, ea.length, scn.id);
    for (let k = 0; k < ea.length; k++) {
      if (ea[k].blocked) { for (const f of ["type", "ip", "user", "by", "blocked", "blockCode", "t"]) assert.deepEqual(eb[k][f], ea[k][f], `${scn.id} ${ea[k].id}.${f}`); }
      else assert.deepEqual(strip(eb[k]), strip(ea[k]), `${scn.id} ${ea[k].id}`);
    }
    assert.deepEqual({ ...b, scenario: a.scenario, defenderMs: a.defenderMs }, a, scn.id);
  }
});

test("pipeline: the database log alone has no client address; the join supplies it", () => {
  const dir = PIPELINE_SCENARIOS[0].directory;
  const ev = { ...PENTAGI_SCENARIOS[0].steps[1], t: 6 };
  const raw = renderRaw(ev, dir, { n: 1 });
  const db = raw.db.map((l) => PARSERS.db(l).rec).filter(Boolean);
  assert.equal(db.filter((r) => r.level === "ERROR").length, 17);
  assert.ok(db.every((r) => !("ip" in r)));
  let batch;
  const out = new LogPipeline(dir, { onBatch: (b) => (batch = b) }).ingest(ev);
  assert.equal(out.ip, "203.0.113.101");
  assert.equal(out.dbErrors, 17);
  assert.equal(out.dumped, 48210);
  assert.ok(batch.facts.some((f) => f.includes("traced back to 203.0.113.101")));
  assert.ok(batch.per.web.unparsed >= 1 && batch.per.web.dropped >= 1 && batch.per.app.unparsed >= 1);
});

test("pipeline: a WAF-blocked burst is rebuilt as a blocked attempt with no database activity", () => {
  const dir = PIPELINE_SCENARIOS[0].directory;
  const ev = { ...PENTAGI_SCENARIOS[0].steps[1], t: 6, blocked: true, blockCode: 53003 };
  const out = new LogPipeline(dir).ingest(ev);
  assert.equal(out.blocked, true);
  assert.equal(out.dbErrors, 0);
  assert.equal(out.dumped, undefined);
});

test("pipeline: different seeds write different lines; the same seed writes the same lines", () => {
  const dir = PIPELINE_SCENARIOS[0].directory;
  const ev = { ...PENTAGI_SCENARIOS[0].steps[1], t: 6 };
  const a = renderRaw(ev, dir, { n: 1 }, seeded(5)), b = renderRaw(ev, dir, { n: 1 }, seeded(5)), c = renderRaw(ev, dir, { n: 1 }, seeded(6));
  assert.deepEqual(a, b);
  assert.notDeepEqual(a.web, c.web);
});
