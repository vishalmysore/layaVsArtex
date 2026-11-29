"""Capture the screenshots used in docs/article.md.

    pip install playwright
    python scripts/capture_screenshots.py [--base https://vishalmysore.github.io/layaVsArtex/] [--live] [--chrome PATH]

Without --live the replays use the recorded answers (no download). With --live, System 1 (Laya int4, WebGPU) is loaded
from Hugging Face into a persistent profile first, so the decisions on screen come from the model running in the page.
"""
import sys, time
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "images"
OUT.mkdir(parents=True, exist_ok=True)
args = sys.argv[1:]
BASE = args[args.index("--base") + 1] if "--base" in args else "https://vishalmysore.github.io/layaVsArtex/"
CHROME = args[args.index("--chrome") + 1] if "--chrome" in args else "C:/Program Files/Google/Chrome/Application/chrome.exe"
LIVE = "--live" in args
S2 = args[args.index("--s2") + 1] if "--s2" in args else None


def shot(page, name, selector=None, full=False):
    path = OUT / f"{name}.png"
    if selector:
        page.locator(selector).first.scroll_into_view_if_needed()
        page.wait_for_timeout(300)
        page.locator(selector).first.screenshot(path=str(path))
    else:
        page.screenshot(path=str(path), full_page=full)
    print("saved", path.relative_to(ROOT), flush=True)


def replay(page, scenario, speed="0"):
    page.evaluate("(id) => window.__lva.pickScenario(id)", scenario)
    page.evaluate("(sp) => { document.getElementById('speed').value = sp; }", speed)
    page.evaluate("() => { window.__done = false; window.__lva.play().then(() => { window.__done = true; }); }")
    page.wait_for_function("() => window.__done", polling=500, timeout=900_000)
    page.evaluate("() => window.__lva.S.cy.fit(undefined, 24)")
    page.wait_for_timeout(600)


def click_card(page, target, action=None):
    page.evaluate("""([t, a]) => { const r = [...window.__lva.S.replay.results].reverse().find((x) => x.decision.target === t && (!a || x.decision.decision === a)); window.__lva.selectResult(r); r.el.scrollIntoView({ block: 'nearest' }); }""", [target, action])
    page.wait_for_timeout(400)


with sync_playwright() as p:
    ctx = p.chromium.launch_persistent_context("C:/wspc-lva-cap", headless=True, executable_path=CHROME, viewport={"width": 1480, "height": 1000}, device_scale_factor=1,
        args=["--enable-unsafe-webgpu", "--disable-background-timer-throttling", "--disable-renderer-backgrounding", "--disable-backgrounding-occluded-windows"])
    page = ctx.pages[0] if ctx.pages else ctx.new_page()
    page.on("pageerror", lambda e: print("PAGE ERROR:", e))
    page.context.new_cdp_session(page).send("Network.clearBrowserCache")  # Pages sends max-age=600: never shoot a stale build
    page.goto(BASE + "index.html")
    page.wait_for_function("() => window.__lva && window.__lva.ready && !document.getElementById('loadBtn').disabled", polling=500, timeout=120_000)
    page.wait_for_timeout(800)
    if LIVE:
        print("loading Laya…", flush=True)
        page.evaluate("() => { window.__l = false; document.getElementById('loadBtn').click(); }")
        page.wait_for_function("() => document.getElementById('loadBtn').textContent === 'Loaded'", polling=1000, timeout=900_000)
        if S2:
            page.select_option("#s2Model", S2)
            page.click("#s2LoadBtn")
            page.wait_for_function("() => document.getElementById('s2LoadBtn').textContent === 'Loaded'", polling=2000, timeout=1_800_000)
    shot(page, "01-overview")
    page.add_style_tag(content=".top { position: static !important; }")  # the sticky header would cover element shots

    replay(page, "artex-chain")
    shot(page, "02-artex-race", ".race")
    shot(page, "03-artex-graph", ".graphcard")
    page.evaluate("() => document.querySelector('.work').scrollIntoView()")
    page.wait_for_timeout(300)
    shot(page, "04-artex-work", ".work")
    click_card(page, "ip:203.0.113.19", "BLOCK_IP")
    shot(page, "05-decision-card", ".dcard.sel")
    shot(page, "06-decision-json", ".tabs")
    page.evaluate("() => window.__lva.showTab('report')")
    shot(page, "07-incident-report", ".tabs")
    page.evaluate("() => window.__lva.showTab('planner')")
    shot(page, "08-planner", ".tabs")
    page.evaluate("() => window.__lva.showTab('log')")
    shot(page, "09-log", ".tabs")

    replay(page, "leaked-secret")
    shot(page, "10-leaked-race", ".race")
    shot(page, "11-leaked-work", ".work")
    click_card(page, "sp:app-billing-sync", "ISOLATE_SERVICE_PRINCIPAL")
    shot(page, "11b-leaked-isolate-card", ".dcard.sel")
    shot(page, "11c-leaked-json", ".tabs")

    replay(page, "quiet-monday")
    shot(page, "12-quiet-work", ".work")
    page.evaluate("""() => { const r = window.__lva.S.replay.results.find((x) => x.decision.target === 'ip:198.51.100.20'); if (r) { window.__lva.selectResult(r); r.el.scrollIntoView({ block: 'nearest' }); } }""")
    page.wait_for_timeout(400)
    shot(page, "13-office-held", ".dcard.sel")
    page.evaluate("""() => { const r = window.__lva.S.replay.results.find((x) => x.s2 && x.s2.validation && !x.s2.validation.ok && x.decision.target === 'sp:ci-deploy'); if (r) { window.__lva.selectResult(r); r.el.scrollIntoView({ block: 'nearest' }); } }""")
    page.wait_for_timeout(400)
    page.evaluate("""() => { const h = [...document.querySelectorAll('#detail h4')].find((x) => x.textContent.startsWith('Laya')); const tab = document.querySelector('.tab[data-tab=detail]'); tab.scrollTop = h.offsetTop - tab.offsetTop - 8; }""")
    page.wait_for_timeout(300)
    shot(page, "13b-s2-rejected", ".tabs")

    page.click("#scoreBtn")
    page.wait_for_function("() => document.querySelector('#scoreOut table')", polling=500, timeout=900_000)
    shot(page, "14-scorecard", ".score")

    page.click('#schemaPresets button:has-text("Invented evidence")')
    shot(page, "15-schema", ".schema")
    page.evaluate("() => window.scrollTo(0, 0)")
    page.wait_for_timeout(300)
    shot(page, "16-status", ".models")
    ctx.close()
