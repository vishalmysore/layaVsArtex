"""Make the animated GIF for social posts: what ARTEX is, how typed decisions defend, and a live replay.

    python scripts/make_gif.py [--base https://vishalmysore.github.io/layaVsArtex/] [--chrome PATH] [--width 1200]

Title cards are rendered as HTML in headless Chrome; the replay frames are captured from the real page with Laya
(System 1) loaded live. Output: docs/images/layavsartex.gif
"""
import io, sys, time
from pathlib import Path
from PIL import Image
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "images" / "layavsartex.gif"
args = sys.argv[1:]
opt = lambda k, d=None: args[args.index(k) + 1] if k in args else d
BASE = opt("--base", "https://vishalmysore.github.io/layaVsArtex/")
CHROME = opt("--chrome", "C:/Program Files/Google/Chrome/Application/chrome.exe")
W = int(opt("--width", "1200")); H = W * 9 // 16

CSS = """
* { box-sizing: border-box; margin: 0; }
body { width: 1200px; height: 675px; background: radial-gradient(1200px 700px at 20% 0%, #13213a 0%, #0b111b 60%); color: #dbe4f0;
  font-family: "Segoe UI", system-ui, sans-serif; padding: 56px 72px; display: flex; flex-direction: column; overflow: hidden; }
.kicker { color: #36d399; font-weight: 700; letter-spacing: 2px; text-transform: uppercase; font-size: 18px; }
h1 { font-size: 56px; line-height: 1.1; margin: 10px 0 14px; }
h1 .red { color: #f87171; } h1 .green { color: #36d399; }
.sub { font-size: 25px; color: #a9b7ca; line-height: 1.4; max-width: 1000px; }
.flow { display: flex; align-items: center; gap: 14px; margin-top: 40px; }
.box { flex: 1; background: #172131; border: 2px solid #243247; border-radius: 14px; padding: 18px 16px; min-height: 128px; }
.box b { display: block; font-size: 24px; margin-bottom: 6px; } .box span { color: #a9b7ca; font-size: 18px; line-height: 1.35; }
.box.atk { border-color: #f87171; } .box.def { border-color: #36d399; }
.arr { font-size: 34px; color: #64748b; }
.stats { display: flex; gap: 22px; margin-top: 34px; }
.stat { flex: 1; background: #172131; border: 2px solid #243247; border-radius: 14px; padding: 24px 20px; }
.stat .n { font-size: 44px; font-weight: 800; color: #f87171; line-height: 1.05; } .stat .t { font-size: 20px; color: #a9b7ca; margin-top: 10px; line-height: 1.35; }
ul { list-style: none; padding: 0; margin-top: 28px; display: grid; gap: 16px; }
li { font-size: 27px; display: flex; gap: 16px; align-items: baseline; } li i { font-style: normal; color: #36d399; font-weight: 800; width: 30px; }
.rows { margin-top: 30px; display: grid; gap: 16px; }
.row { display: flex; justify-content: space-between; align-items: center; background: #172131; border-radius: 14px; padding: 20px 26px; font-size: 27px; border: 2px solid #243247; }
.row .r { font-weight: 800; } .bad { color: #f87171; } .good { color: #36d399; }
.row.win { border-color: #36d399; }
.foot { margin-top: auto; color: #6b7c93; font-size: 17px; display: flex; justify-content: space-between; }
.url { color: #60a5fa; font-size: 30px; font-weight: 700; margin-top: 26px; }
.shot { margin-top: 22px; border-radius: 12px; border: 2px solid #243247; max-width: 640px; }
.split { display: flex; gap: 36px; align-items: flex-start; }
"""

FOOT = '<div class="foot"><span>Source: Microsoft Security Blog, 25 Nov 2026</span><span>Educational demo · synthetic data</span></div>'

CARDS = {
    "what": f"""<div class="kicker">What is ARTEX?</div>
<h1>A team of <span class="red">AI agents</span> that runs an attack by itself</h1>
<div class="sub">Open-source AI pentest framework now used by real threat actors. It adds no new techniques. It is just very fast and never gets tired.</div>
<div class="flow">
  <div class="box atk"><b>Planner</b><span>reads a knowledge graph of everything found so far</span></div><div class="arr">→</div>
  <div class="box atk"><b>Intents</b><span>short orders: spray, enumerate, grab secrets</span></div><div class="arr">→</div>
  <div class="box atk"><b>Workers</b><span>run real tools and write results back</span></div><div class="arr">↺</div>
  <div class="box atk"><b>Graph</b><span>every new finding wakes the planner again</span></div>
</div>{FOOT}""",
    "speed": f"""<div class="kicker">Why it is dangerous</div>
<h1>Machine speed beats a <span class="red">ticket queue</span></h1>
<div class="stats">
  <div class="stat"><div class="n">~2,900</div><div class="t">failed sign-ins per minute in one password-spray campaign</div></div>
  <div class="stat"><div class="n">5 min</div><div class="t">from a client secret on GitHub to reading Azure Key Vault</div></div>
  <div class="stat"><div class="n">↺</div><div class="t">blocked? it simply tries again through a new path</div></div>
</div>{FOOT}""",
    "idea": """<div class="kicker">The defence</div>
<h1>Same loop, pointed the other way, with <span class="green">typed decisions</span></h1>
<ul>
  <li><i>1</i>Code counts the evidence in the logs. The model never invents facts.</li>
  <li><i>2</i>A small decision model picks from a closed list of actions.</li>
  <li><i>3</i>Every decision cites real log events, and a validator checks it.</li>
  <li><i>4</i>Reversible actions run in seconds. Irreversible ones wait for a human.</li>
</ul>
<div class="foot"><span>Decision model: Laya (421M) by ConvAI Innovations, running in the browser</span><span>layaVsArtex</span></div>""",
    "result": """<div class="kicker">Leaked-secret replay · synthetic logs</div>
<h1>The attacker needs <span class="red">9 minutes</span></h1>
<div class="rows">
  <div class="row"><span>No defender</span><span class="r bad">Global Admin at minute 9</span></div>
  <div class="row"><span>Human analysts only (10, 30 or 60 min)</span><span class="r bad">Global Admin at minute 9</span></div>
  <div class="row win"><span>Typed-decision loop</span><span class="r good">Contained at T+0:02</span></div>
</div>
<div class="foot"><span>Same script, same logs. Only the defender changes.</span><span>Educational demo · synthetic data</span></div>""",
    "restraint": """<div class="split"><div style="flex:1">
<div class="kicker">And it knows when not to act</div>
<h1 style="font-size:46px">Lockout storm at the office? <span class="green">Not blocked.</span></h1>
<div class="sub" style="font-size:22px">The model proposed blocking the office network. The gate held it (high blast radius) and the validator rejected it (only benign evidence). A small LLM proposed the same block: rejected too. On the build server it even made up evidence IDs: rejected.<br><br><b style="color:#dbe4f0">0 legitimate identities contained across 432 replays.</b></div>
</div><img class="shot" src="IMG13" style="width:520px"></div>""",
    "end": """<div class="kicker">layaVsArtex</div>
<h1>Attackers gave their agents a knowledge graph. <span class="green">So did we.</span></h1>
<div class="sub">Try the live demo: three replays, a race against the clock, and a schema you can try to break.</div>
<div class="url">vishalmysore.github.io/layaVsArtex</div>
<div class="foot"><span>Educational demo on synthetic data · not affiliated with Microsoft or ConvAI Innovations</span><span>Laya by ConvAI Innovations · WebLLM</span></div>""",
}


def card(page, key):
    import base64
    img = "data:image/png;base64," + base64.b64encode((ROOT / "docs/images/13-office-held.png").read_bytes()).decode()
    html = CARDS[key].replace("IMG13", img)
    page.set_viewport_size({"width": 1200, "height": 675})
    page.set_content(f"<html><head><style>{CSS}</style></head><body>{html}</body></html>")
    page.wait_for_timeout(300)
    return Image.open(io.BytesIO(page.screenshot())).convert("RGB")


def caption(img, text):
    """Fit a page capture into the 16:9 frame under a caption bar."""
    from PIL import ImageDraw, ImageFont
    frame = Image.new("RGB", (1200, 675), (11, 17, 27))
    bar = 46
    im = img.copy(); im.thumbnail((1200, 675 - bar))
    frame.paste(im, ((1200 - im.width) // 2, bar))
    d = ImageDraw.Draw(frame)
    try: f = ImageFont.truetype("segoeuib.ttf", 22)
    except OSError: f = ImageFont.load_default()
    d.rectangle([0, 0, 1200, bar], fill=(19, 33, 58))
    d.ellipse([22, 16, 36, 30], fill=(54, 211, 153))
    d.text((48, 11), text, font=f, fill=(219, 228, 240))
    return frame


frames = []  # (image, ms)
with sync_playwright() as p:
    ctx = p.chromium.launch_persistent_context("C:/wspc-lva-cap", headless=True, executable_path=CHROME, viewport={"width": 1200, "height": 675},
        args=["--enable-unsafe-webgpu", "--disable-background-timer-throttling", "--disable-renderer-backgrounding", "--disable-backgrounding-occluded-windows", "--allow-file-access-from-files"])
    page = ctx.pages[0] if ctx.pages else ctx.new_page()
    for k, ms in (("what", 4200), ("speed", 4000), ("idea", 4600)):
        frames.append((card(page, k), ms))

    # live replay
    page.context.new_cdp_session(page).send("Network.clearBrowserCache")
    page.set_viewport_size({"width": 1280, "height": 900})
    page.goto(BASE + "index.html")
    page.wait_for_function("() => window.__lva && window.__lva.ready && !document.getElementById('loadBtn').disabled", polling=500, timeout=120_000)
    page.evaluate("() => document.getElementById('loadBtn').click()")
    page.wait_for_function("() => document.getElementById('loadBtn').textContent === 'Loaded'", polling=1000, timeout=900_000)
    page.add_style_tag(content=".top{position:static!important} #cy{height:400px!important} .feed{height:426px!important} .clock .big{font-size:24px}")
    page.evaluate("() => window.__lva.pickScenario('leaked-secret')")
    page.evaluate("() => { document.getElementById('speed').value = '900'; }")
    page.evaluate("() => document.getElementById('race').scrollIntoView()")
    page.wait_for_timeout(500)

    def grab():
        box_r = page.locator("#race").bounding_box(); box_w = page.locator(".work").bounding_box()
        clip = {"x": 0, "y": box_r["y"] - 6, "width": 1280, "height": box_w["y"] + box_w["height"] - box_r["y"] + 12}
        return Image.open(io.BytesIO(page.screenshot(clip=clip))).convert("RGB")

    cap = "Live replay: leaked secret · Laya (421M) deciding in the browser · synthetic logs"
    frames.append((caption(grab(), cap), 900))
    page.evaluate("() => { window.__done = false; window.__lva.play().then(() => { window.__done = true; }); }")
    t0 = time.time()
    while not page.evaluate("() => window.__done") and time.time() - t0 < 300:
        frames.append((caption(grab(), cap), 260))
        page.wait_for_timeout(550)
    page.evaluate("() => window.__lva.S.cy.fit(undefined, 20)")
    page.evaluate("""() => { const r = [...window.__lva.S.replay.results].find((x) => x.decision.decision === 'ISOLATE_SERVICE_PRINCIPAL'); if (r) { window.__lva.selectResult(r); r.el.scrollIntoView({ block: 'nearest' }); } document.getElementById('race').scrollIntoView(); }""")
    page.wait_for_timeout(600)
    frames.append((caption(grab(), "Contained at T+0:02 · ISOLATE_SERVICE_PRINCIPAL, decided by Laya, auto-applied (reversible)"), 3800))

    page.set_viewport_size({"width": 1200, "height": 675})
    for k, ms in (("result", 4400), ("restraint", 5200), ("end", 5000)):
        frames.append((card(page, k), ms))
    ctx.close()

# keep the replay to ~30 frames so the file stays small enough for LinkedIn
live = [i for i, (_, ms) in enumerate(frames) if ms == 260]
if len(live) > 30:
    keep = set(live[:: max(1, len(live) // 30)])
    frames = [f for i, f in enumerate(frames) if i not in live or i in keep]

imgs, durs = [], []
for im, ms in frames:
    if W != 1200: im = im.resize((W, H), Image.LANCZOS)
    imgs.append(im.quantize(colors=128, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE))
    durs.append(ms)
imgs[0].save(OUT, save_all=True, append_images=imgs[1:], duration=durs, loop=0, optimize=True, disposal=1)
print(f"wrote {OUT.relative_to(ROOT)}: {len(imgs)} frames, {sum(durs)/1000:.1f} s, {OUT.stat().st_size/1e6:.2f} MB")
for i, (im, ms) in enumerate(frames):
    if ms != 260 or i % 6 == 0:
        im.save(ROOT / ".cache" / f"gif_{i:02d}.png")
