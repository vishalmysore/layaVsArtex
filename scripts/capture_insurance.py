"""Capture the screenshots for docs/insurance.md from the deployed site (insurance tab).

    python scripts/capture_insurance.py [--base https://vishalmysore.github.io/layaVsArtex/] [--live] [--chrome PATH]
"""
import sys
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "images"
args = sys.argv[1:]
BASE = args[args.index("--base") + 1] if "--base" in args else "https://vishalmysore.github.io/layaVsArtex/"
CHROME = args[args.index("--chrome") + 1] if "--chrome" in args else "C:/Program Files/Google/Chrome/Application/chrome.exe"
LIVE = "--live" in args


def shot(page, name, selector=None):
    path = OUT / f"{name}.png"
    if selector:
        page.locator(selector).first.scroll_into_view_if_needed(); page.wait_for_timeout(300)
        page.locator(selector).first.screenshot(path=str(path))
    else:
        page.screenshot(path=str(path))
    print("saved", path.relative_to(ROOT), flush=True)


def replay(page, scenario):
    page.evaluate("(id) => window.__lva.pickScenario(id)", scenario)
    page.evaluate("() => { document.getElementById('speed').value = '0'; window.__done = false; window.__lva.play().then(() => { window.__done = true; }); }")
    page.wait_for_function("() => window.__done", polling=500, timeout=900_000)
    page.evaluate("() => window.__lva.S.cy.fit(undefined, 24)")
    page.wait_for_timeout(600)


def select(page, target, action=None, scroll_to=None):
    page.evaluate("""([t, a]) => { const r = [...window.__lva.S.replay.results].reverse().find((x) => x.decision.target === t && (!a || x.decision.decision === a)); window.__lva.selectResult(r); r.el.scrollIntoView({ block: 'nearest' }); }""", [target, action])
    page.wait_for_timeout(400)


with sync_playwright() as p:
    ctx = p.chromium.launch_persistent_context("C:/wspc-lva-cap", headless=True, executable_path=CHROME, viewport={"width": 1480, "height": 1000},
        args=["--enable-unsafe-webgpu", "--disable-background-timer-throttling", "--disable-renderer-backgrounding", "--disable-backgrounding-occluded-windows"])
    page = ctx.pages[0] if ctx.pages else ctx.new_page()
    page.on("pageerror", lambda e: print("PAGE ERROR:", e))
    page.context.new_cdp_session(page).send("Network.clearBrowserCache")
    page.goto(BASE + "index.html?domain=insurance")
    page.wait_for_function("() => window.__lva && window.__lva.ready && !document.getElementById('loadBtn').disabled", polling=500, timeout=120_000)
    if LIVE:
        page.evaluate("() => document.getElementById('loadBtn').click()")
        page.wait_for_function("() => document.getElementById('loadBtn').textContent === 'Loaded'", polling=1000, timeout=900_000)
    page.add_style_tag(content=".top { position: static !important; }")
    page.evaluate("() => document.querySelector('.controls').scrollIntoView()")
    page.wait_for_timeout(400)
    shot(page, "ins-01-tab", ".controls")

    replay(page, "ins-broker-portal")
    shot(page, "ins-02-broker-race", ".race")
    shot(page, "ins-03-broker-work", ".work")
    select(page, "ip:203.0.113.77", "BLOCK_IP")
    shot(page, "ins-04-retry-card", ".dcard.sel")
    select(page, "ip:203.0.113.62", "BLOCK_IP")
    shot(page, "ins-05-stuffing-card", ".dcard.sel")
    page.evaluate("() => window.__lva.showTab('log')")
    shot(page, "ins-06-broker-log", ".tabs")

    replay(page, "ins-leaked-key")
    shot(page, "ins-07-key-race", ".race")
    shot(page, "ins-08-key-work", ".work")
    select(page, "sp:app-claims-api", "NO_ACTION")
    shot(page, "ins-09-key-miss", ".dcard.sel")
    select(page, "sp:app-claims-api", "ISOLATE_SERVICE_PRINCIPAL")
    shot(page, "ins-10-key-isolate", ".dcard.sel")
    page.evaluate("() => window.__lva.showTab('planner')")
    shot(page, "ins-11-key-planner", ".tabs")

    replay(page, "ins-renewal")
    shot(page, "ins-12-renewal-work", ".work")
    select(page, "ip:198.51.100.30")
    shot(page, "ins-13-broker-office-held", ".dcard.sel")
    select(page, "user:broker.lindqvist", "MONITOR")
    shot(page, "ins-14-renewal-docs", ".dcard.sel")
    select(page, "sp:app-claims-api")
    shot(page, "ins-15-release-404s", ".dcard.sel")

    page.click("#scoreBtn")
    page.wait_for_function("() => document.querySelector('#scoreOut table')", polling=500, timeout=900_000)
    shot(page, "ins-16-scorecard", ".score")
    ctx.close()
