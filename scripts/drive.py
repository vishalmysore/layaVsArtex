"""Drive the page in headless Chrome with the real models: probe Laya's answers, and record web/recorded.json.

    pip install playwright
    python serve.py 5194                       # in another terminal
    python scripts/drive.py probe   [--s2 MODEL] [--variant q4e8] [--backend webgpu]   # print every decision
    python scripts/drive.py record  [--s2 MODEL] [--domains hexstrike,pentagi]          # sweep settings -> web/recorded.json
                                                                                       # (--domains: only those tabs; shipped answers are kept)
    python scripts/drive.py js FILE.js                                                 # run an async function body in the page

Uses an installed Chrome with WebGPU and a persistent profile at a SHORT path (Cache Storage fails under long paths
on Windows), so the models download once.
"""
import json, sys, time
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
args = sys.argv[1:]
cmd = args[0] if args else "help"
opt = lambda k, d=None: args[args.index(k) + 1] if k in args else d
BASE = opt("--base", "http://localhost:5194/")
CHROME = opt("--chrome", "C:/Program Files/Google/Chrome/Application/chrome.exe")
PROFILE = opt("--profile", "C:/wspc-lva")
VARIANT, BACKEND, S2 = opt("--variant", "q4e8"), opt("--backend", "webgpu"), opt("--s2")

LOAD = """async ({ variant, backend, s2 }) => {
  const L = window.__lva;
  for (let i = 0; i < 600 && document.getElementById("loadBtn").disabled; i++) await new Promise((r) => setTimeout(r, 100));
  const MD = L.MD;
  await MD.startLaya({ variant, backend, onStatus: () => {}, onProgress: () => {} });
  if (s2) await MD.startS2({ model: s2 });
  return { laya: MD.M.info, s2: MD.M.s2?.model || null };
}"""

PROBE = """async ({ sweep, only }) => {
  const { ALL_SCENARIOS, domainOf } = await import("./domains.js");
  const SCENARIOS = only ? ALL_SCENARIOS.filter((s) => only.includes(domainOf(s).id)) : ALL_SCENARIOS;
  const { Replay } = await import("./engine.js");
  const L = window.__lva, MD = L.MD;
  const out = [];
  for (const cfg of sweep) {
    for (const scn of SCENARIOS) {
      const r = new Replay(scn, MD.models(), { ...L.settings(), ...cfg });
      const sum = await r.run();
      out.push({ cfg, scenario: scn.id, summary: sum, decisions: r.results.map((x) => ({
        t: x.intent.t, target: x.decision.target, decision: x.decision.decision, by: x.decision.decided_by, route: x.route,
        grade: x.grade, layaGrade: x.layaGrade, laya: x.laya && { action: x.laya.action, p: x.laya.p, hostile: x.laya.hostile, probs: x.laya.probabilities },
        hold: x.decision.hold_reasons, s2: x.s2 && { raw: x.s2.raw, ok: x.s2.validation?.ok, err: x.s2.error || x.s2.validation?.errors }, state: x.state, ms: x.ms })) });
    }
  }
  return { out, recorded: MD.exportRecorded() };
}"""


def run_job(page, js, arg, every=10):
    page.evaluate("""([js, arg]) => { window.__job = { done: false }; (async () => (0, eval)('(' + js + ')')(arg))()
        .then((r) => { window.__job.result = r; }).catch((e) => { window.__job.error = String(e && e.stack || e); }).finally(() => { window.__job.done = true; }); }""", [js, arg])
    t0 = time.time()
    while not page.evaluate("() => window.__job.done"):
        time.sleep(every)
        print(f"  {time.time() - t0:6.0f}s", flush=True)
    err = page.evaluate("() => window.__job.error || null")
    if err:
        raise SystemExit("job failed: " + err)
    return page.evaluate("() => window.__job.result")


SWEEP_PROBE = [{}]
# settings the page offers; each changes timing and so what the defender sees, so each is recorded
SWEEP_RECORD = [{"tau": t, "analystDelay": a, "useS2": s} for t in [round(0.2 + 0.05 * i, 2) for i in range(17)] + [1.01] for a in (10, 30, 60, None) for s in (True, False)]

with sync_playwright() as p:
    ctx = p.chromium.launch_persistent_context(PROFILE, headless=True, executable_path=CHROME, viewport={"width": 1440, "height": 960},
        args=["--enable-unsafe-webgpu", "--disable-background-timer-throttling", "--disable-renderer-backgrounding", "--disable-backgrounding-occluded-windows"])
    page = ctx.pages[0] if ctx.pages else ctx.new_page()
    page.on("pageerror", lambda e: print("PAGE ERROR:", e))
    page.on("console", lambda m: m.type == "error" and print("console:", m.text[:300]))
    page.goto(BASE + "index.html")
    page.wait_for_function("() => window.__lva && window.__lva.ready", timeout=60_000, polling=500)
    if cmd == "js":
        print(json.dumps(run_job(page, "async () => {" + Path(args[1]).read_text() + "}", None), indent=1)[:20000])
        sys.exit()
    print("loading models…", flush=True)
    print(run_job(page, LOAD, {"variant": VARIANT, "backend": BACKEND, "s2": S2}, every=15))
    sweep = SWEEP_RECORD if cmd == "record" else SWEEP_PROBE
    res = run_job(page, PROBE, {"sweep": sweep, "only": opt("--domains") and opt("--domains").split(",")}, every=20)
    (ROOT / ".cache").mkdir(exist_ok=True)
    (ROOT / ".cache" / f"{cmd}.json").write_text(json.dumps(res["out"], indent=1))
    if cmd == "record":
        (ROOT / "web" / "recorded.json").write_text(json.dumps(res["recorded"], separators=(",", ":")))
        print("wrote web/recorded.json:", len(res["recorded"]["laya"]), "Laya answers,", len(res["recorded"]["s2"]), "System 2 answers")
    for o in res["out"][: len(SWEEP_PROBE) * 6]:
        print("\n==", o["scenario"], json.dumps(o["summary"]))
        for d in o["decisions"]:
            l = d["laya"] or {}
            print(f"  {d['t']:6.2f} {d['target']:26s} {d['decision']:26s} {d['route']:7s} {d['grade']:17s} laya={l.get('action')} p={l.get('p', 0):.2f} host={l.get('hostile', 0):.2f} {' | '.join(d['hold'])[:90]}")
    ctx.close()
