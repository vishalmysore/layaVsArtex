"""Capture the screenshots for docs/hexstrike.md and docs/pentagi.md from the deployed site.

    python scripts/capture_attackers.py [--base https://vishalmysore.github.io/layaVsArtex/] [--live] [--chrome PATH] [--only hexstrike|pentagi]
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
    print("  replay", scenario, flush=True)
    page.evaluate("(id) => window.__lva.pickScenario(id)", scenario)
    page.evaluate("() => { document.getElementById('speed').value = '0'; window.__done = false; window.__lva.play().then(() => { window.__done = true; }); }")
    page.wait_for_function("() => window.__done", polling=500, timeout=900_000)
    page.evaluate("() => window.__lva.S.cy.fit(undefined, 24)")
    page.wait_for_timeout(600)


def select(page, target, action=None):
    """Select the last decision on target (with that final action if given; any action otherwise)."""
    found = page.evaluate("""([t, a]) => { const rs = [...window.__lva.S.replay.results].reverse();
        const r = rs.find((x) => x.decision.target === t && (!a || x.decision.decision === a || x.applied?.action === a)) || rs.find((x) => x.decision.target === t);
        if (!r) return null; window.__lva.selectResult(r); r.el.scrollIntoView({ block: 'nearest' }); return r.decision.decision; }""", [target, action])
    page.wait_for_timeout(400)
    print("  selected", target, found, flush=True)
    return found


def tab(page, domain, prefix, attack, benign, cards_attack, cards_benign):
    page.evaluate("(d) => window.__lva.renderDomain(d, true)", domain)
    page.wait_for_timeout(500)
    page.evaluate("() => document.querySelector('.controls').scrollIntoView()")
    shot(page, f"{prefix}-01-tab", ".controls")
    replay(page, attack)
    shot(page, f"{prefix}-02-race", ".race")
    shot(page, f"{prefix}-03-work", ".work")
    n = 4
    for target, action, name in cards_attack:
        if select(page, target, action):
            shot(page, f"{prefix}-{n:02d}-{name}", ".dcard.sel")
        n += 1
    page.evaluate("() => window.__lva.showTab('log')")
    shot(page, f"{prefix}-{n:02d}-log", ".tabs"); n += 1
    page.evaluate("() => window.__lva.showTab('planner')")
    shot(page, f"{prefix}-{n:02d}-planner", ".tabs"); n += 1
    replay(page, benign)
    shot(page, f"{prefix}-{n:02d}-benign-work", ".work"); n += 1
    for target, action, name in cards_benign:
        if select(page, target, action):
            shot(page, f"{prefix}-{n:02d}-{name}", ".dcard.sel")
        n += 1
    page.click("#scoreBtn")
    page.wait_for_function("() => document.querySelector('#scoreOut table')", polling=500, timeout=900_000)
    shot(page, f"{prefix}-{n:02d}-scorecard", ".score")


with sync_playwright() as p:
    ctx = p.chromium.launch_persistent_context("C:/wspc-lva-cap", headless=True, executable_path=CHROME, viewport={"width": 1480, "height": 1000},
        args=["--enable-unsafe-webgpu", "--disable-background-timer-throttling", "--disable-renderer-backgrounding", "--disable-backgrounding-occluded-windows"])
    page = ctx.pages[0] if ctx.pages else ctx.new_page()
    page.on("pageerror", lambda e: print("PAGE ERROR:", e))
    page.context.new_cdp_session(page).send("Network.clearBrowserCache")
    page.goto(BASE + "index.html?domain=hexstrike")
    page.wait_for_function("() => window.__lva && window.__lva.ready && !document.getElementById('loadBtn').disabled", polling=500, timeout=120_000)
    if LIVE:
        page.evaluate("() => document.getElementById('loadBtn').click()")
        page.wait_for_function("() => document.getElementById('loadBtn').textContent === 'Loaded'", polling=1000, timeout=900_000)
    page.add_style_tag(content=".top { position: static !important; }")

    ONLY = args[args.index("--only") + 1] if "--only" in args else "hexstrike,pentagi"
    if "hexstrike" in ONLY: tab(page, "hexstrike", "hx", "hx-day-one", "hx-patch-night",
        [("ip:203.0.113.91", "BLOCK_IP", "exploit-block"), ("ip:203.0.113.93", "BLOCK_IP", "session-ip-block"),
         ("user:m.haddad", None, "hijacked-user"), ("user:it.admin", "REVOKE_SESSIONS", "admin-revoke"), ("ip:203.0.113.15", None, "background-scanner")],
        [("ip:198.51.100.40", None, "asm-vendor"), ("user:it.admin", None, "patch-under-ticket")])
    if "pentagi" in ONLY: tab(page, "pentagi", "pa", "pa-sqli-shell", "pa-pentest-week",
        [("ip:203.0.113.101", "BLOCK_IP", "sqli-block"), ("ip:203.0.113.102", "BLOCK_IP", "dumped-login-block"),
         ("user:admin.patel", None, "admin-account"), ("ip:203.0.113.103", None, "third-address")],
        [("ip:198.51.100.50", None, "pentest-firm"), ("ip:192.0.2.10", None, "load-test"), ("user:admin.patel", None, "release-under-ticket")])
    ctx.close()
