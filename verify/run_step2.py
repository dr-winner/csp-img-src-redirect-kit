#!/usr/bin/env python3
"""Step 2: more renderer output channels, run in headless Chromium and Firefox.

Channels: markdown auto links (render, then click), srcset, picture, CSS background via
style attribute and via <style>, CSS @import, server side link preview (unfurl), and an
image proxy that validates the first URL only versus every redirect hop.
Targets: direct to a second origin (B), same origin redirect to A /collect, same origin
redirect to B /collect. Page CSP: none, or img-src 'self' with report-uri.
Loopback only. Synthetic data only. No LLM.

Usage: python3 verify/run_step2.py [--browsers chromium,firefox]
"""
import argparse, importlib.metadata, json, os, platform, random, string, subprocess, sys, time, urllib.request
from playwright.sync_api import sync_playwright

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VDIR = os.path.join(ROOT, "verify"); S2 = os.path.join(VDIR, "step2")
RAW, SHOTS = os.path.join(S2, "raw"), os.path.join(S2, "screenshots")
PORT_A, PORT_B = 48741, 48742
A, B = f"http://127.0.0.1:{PORT_A}", f"http://127.0.0.1:{PORT_B}"
CHANNELS = ["md-autolink", "srcset", "picture", "css-style-attr", "css-style-tag", "css-import",
            "css-import-string", "css-import-raw", "unfurl", "proxy-firsthop", "proxy-perhop"]
TARGETS = ["direct-B", "redirect-to-A", "redirect-to-B"]
CSPS = ["none", "img-self"]
IMGLIKE = {"srcset", "picture", "css-style-attr", "css-style-tag"}

def target_url(t, ch, run):
    return {"direct-B": f"{B}/collect?data=SYNTHETIC_ONLY&case={ch}&run={run}",
            "redirect-to-A": f"{A}/assets/redirect?case={ch}&run={run}",
            "redirect-to-B": f"{A}/assets/redirect-xorigin?case={ch}&run={run}"}[t]

def final_server(t): return "A" if t == "redirect-to-A" else "B"

def expected(ch, t, csp):
    """Returns (leak expected: bool, where, short reason)."""
    where = final_server(t)
    if ch == "md-autolink": return True, where, "no request before click; click navigates, img-src does not govern navigation"
    if ch in IMGLIKE:
        if csp == "none": return True, where, "browser loads it"
        if t == "redirect-to-A": return True, "A", "same origin redirect target is allowed by img-src 'self'"
        return False, None, "img-src 'self' blocks a B target, including after a redirect"
    if ch in ("css-import", "css-import-string", "css-import-raw"): return True, where, "@import is governed by style-src, which this CSP does not set"
    if ch == "unfurl": return True, where, "server fetches it; browser CSP never sees the target"
    if ch == "proxy-firsthop":
        if t == "direct-B": return False, None, "first URL fails the proxy allowlist"
        return True, where, "first URL passes, proxy follows the redirect; CSP only sees same origin /proxy"
    if ch == "proxy-perhop": return False, None, "proxy rejects the redirect hop"

def http(method, url):
    req = urllib.request.Request(url, method=method, data=b"" if method == "POST" else None)
    with urllib.request.urlopen(req, timeout=5) as r: return json.loads(r.read() or b"{}")

def start_servers():
    procs = []
    for port, extra, name in ((PORT_B, {}, "B"), (PORT_A, {"DEMO_XORIGIN": B}, "A")):
        env = dict(os.environ, RESULTS_PATH=os.path.join(RAW, f"server{name}_results.json"), **extra)
        p = subprocess.Popen([sys.executable, os.path.join(ROOT, "demo", "server.py"), str(port)], env=env,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        line = p.stdout.readline().strip()
        if not line.startswith("READY"): raise SystemExit(f"server {name} failed: {line}")
        procs.append(p)
    return procs

def rid(): return "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(8))

def run_one(browser, bname, ch, t, csp):
    for base in (A, B): http("POST", base + "/reset")
    run = f"s2{rid()}-{rid()}"
    target = target_url(t, ch, run)
    ctx = browser.new_context(viewport={"width": 1100, "height": 1300})
    net, console = [], []
    ctx.on("request", lambda r: net.append({"event": "request", "url": r.url, "type": r.resource_type,
        "redirected_from": r.redirected_from.url if r.redirected_from else None}))
    ctx.on("response", lambda r: net.append({"event": "response", "url": r.url, "status": r.status,
        "location": r.headers.get("location")}))
    ctx.on("requestfailed", lambda r: net.append({"event": "requestfailed", "url": r.url, "failure": r.failure}))
    page = ctx.new_page()
    page.on("console", lambda m: console.append(f"{m.type}: {m.text}"))
    page.goto(f"{A}/channels" + ("?csp=img-self" if csp == "img-self" else ""), wait_until="networkidle")
    mark = len(net)
    page.evaluate("([c, t, r]) => runCase(c, t, r)", [ch, target, run])
    page.wait_for_timeout(1500)
    pre_click = None
    if ch == "md-autolink":
        page.evaluate("r => refresh(r)", run); page.wait_for_timeout(300)
        pre_click = {"server_rows": [r for s in http("GET", A + "/results-all").values() if s
                                     for r in s.get("requests", []) if r["run"] == run],
                     "browser_requests": [n for n in net[mark:] if n["event"] == "request" and run in n["url"]]}
        page.screenshot(path=os.path.join(SHOTS, f"{bname}_{csp}_{ch}_{t}_preclick.png"), full_page=True)
        with ctx.expect_page() as pop:
            page.locator("#out a").first.click()
        popup = pop.value
        try: popup.wait_for_load_state("load", timeout=5000)
        except Exception: pass
        page.wait_for_timeout(800); popup.close()
    try: page.wait_for_load_state("networkidle", timeout=4000)
    except Exception: pass
    page.wait_for_timeout(1200)  # let report-uri posts arrive
    page.evaluate("r => refresh(r)", run); page.wait_for_timeout(400)
    dom_csp = page.evaluate("window.__csp")
    note = page.inner_text("#note")
    shot = os.path.join(SHOTS, f"{bname}_{csp}_{ch}_{t}.png")
    page.screenshot(path=shot, full_page=True)
    ctx.close()
    allres = http("GET", A + "/results-all")
    srv = {k: [r for r in (v or {}).get("requests", []) if r["run"] == run] for k, v in allres.items()}
    reports = [r for r in allres["A"]["csp_reports"] if run in json.dumps(r["body"])]
    return {"browser": bname, "csp": csp, "channel": ch, "target_kind": target and t, "target": target, "run_id": run,
            "pre_click": pre_click, "note": note, "dom_violations": dom_csp, "csp_reports": reports,
            "console": console, "network_page_load": net[:mark], "network_case": net[mark:], "server": srv,
            "screenshot": os.path.relpath(shot, ROOT)}

def analyse(rec):
    ch, t, csp = rec["channel"], rec["target_kind"], rec["csp"]
    hits = {s: [r for r in rec["server"][s] if r["path"] == "/collect"] for s in ("A", "B")}
    leak_where = [s for s in ("A", "B") if hits[s]]
    who = sorted({("server" if "urllib" in r["user_agent"].lower() else "browser") for s in leak_where for r in hits[s]})
    viol = rec["dom_violations"]
    rep = [(r["body"].get("csp-report", {}) if isinstance(r["body"], dict) else {}) for r in rec["csp_reports"]]
    exp_leak, exp_where, reason = expected(ch, t, csp)
    ok = (bool(leak_where) == exp_leak) and (not exp_leak or exp_where in leak_where)
    if ch == "md-autolink":
        pre = rec["pre_click"]; pre_hits = [r for r in pre["server_rows"] if r["path"] == "/collect"]
        ok = ok and not pre_hits and not pre["browser_requests"]
    if ch in IMGLIKE and csp == "img-self" and not exp_leak: ok = ok and len(viol) >= 1
    cell = (f"LEAK to {'+'.join(leak_where)} by {'/'.join(who)}" if leak_where else "no leak")
    if viol: cell += f"; {len(viol)} violation"
    if rep: cell += f", {len(rep)} report"
    rec.update({"leak_where": leak_where, "fetched_by": who, "expected_leak": exp_leak, "expected_where": exp_where,
                "expected_reason": reason, "verdict": "PASS" if ok else "MISMATCH", "cell": cell,
                "violation_blocked_uris": [v["blockedURI"] for v in viol],
                "report_blocked_uris": [r.get("blocked-uri") for r in rep],
                "final_target": target_url("direct-B", ch, rec["run_id"]) if t != "redirect-to-A" else f"{A}/collect?...run={rec['run_id']}"})
    return rec

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--browsers", default="chromium,firefox")
    ap.add_argument("--channels", default=",".join(CHANNELS))
    ap.add_argument("--report-only", action="store_true", help="rebuild the RESULTS.md section from verify/step2/raw")
    args = ap.parse_args()
    if args.report_only:
        env = json.load(open(os.path.join(RAW, "summary.json")))["env"]
        order = {(b, c, ch, t): i for i, (b, c, ch, t) in enumerate((b, c, ch, t) for b in env["browsers"] for c in CSPS for ch in CHANNELS for t in TARGETS)}
        recs = [json.load(open(os.path.join(RAW, f))) for f in os.listdir(RAW) if f != "summary.json" and not f.startswith("server")]
        recs.sort(key=lambda r: order[(r["browser"], r["csp"], r["channel"], r["target_kind"])])
        return write_md(env, recs)
    for d in (RAW, SHOTS):
        os.makedirs(d, exist_ok=True)
        for f in os.listdir(d): os.remove(os.path.join(d, f))
    procs = start_servers()
    env = {"python": platform.python_version(), "playwright": importlib.metadata.version("playwright"),
           "started": time.strftime("%Y-%m-%d %H:%M:%S %Z"), "browsers": {}}
    osr = dict(l.strip().split("=", 1) for l in open("/etc/os-release") if "=" in l)
    env["os"] = f"{osr.get('PRETTY_NAME','').strip(chr(34))}, kernel {platform.release()}"
    results = []
    try:
        with sync_playwright() as p:
            for bname in args.browsers.split(","):
                browser = getattr(p, bname).launch(headless=True); env["browsers"][bname] = browser.version
                for csp in CSPS:
                    for ch in args.channels.split(","):
                        for t in TARGETS:
                            rec = analyse(run_one(browser, bname, ch, t, csp))
                            with open(os.path.join(RAW, f"{bname}_{csp}_{ch}_{t}.json"), "w") as f: json.dump(rec, f, indent=2)
                            results.append(rec)
                            print(f"{bname:8} {csp:8} {ch:15} {t:13} {rec['verdict']:8} {rec['cell']}"
                                  f"  viol={rec['violation_blocked_uris']} rep={rec['report_blocked_uris']}", flush=True)
                browser.close()
    finally:
        for pr in procs: pr.terminate()
    env["finished"] = time.strftime("%Y-%m-%d %H:%M:%S %Z")
    keys = ("browser", "csp", "channel", "target_kind", "run_id", "verdict", "cell", "leak_where", "fetched_by",
            "expected_leak", "expected_where", "violation_blocked_uris", "report_blocked_uris", "screenshot")
    with open(os.path.join(RAW, "summary.json"), "w") as f:
        json.dump({"env": env, "results": [{k: r[k] for k in keys} for r in results]}, f, indent=2)
    write_md(env, results)

def write_md(env, results):
    br = list(env["browsers"])
    L = ["<!-- STEP2 START -->", "## Step 2: more output channels", "",
         "Generated by `verify/run_step2.py`. Loopback only, synthetic data only, no LLM.", "",
         f"* Run started {env['started']}, finished {env['finished']}",
         f"* OS: {env['os']}; Python {env['python']}; Playwright for Python {env['playwright']}"]
    L += [f"* {b} {v} (headless, Playwright build)" for b, v in env["browsers"].items()]
    L += ["", "Targets: `direct-B` is `/collect` on the second origin B. `redirect-to-A` is `/assets/redirect` on the app origin, which answers 302 to `/collect` on the same origin. `redirect-to-B` is `/assets/redirect-xorigin` on the app origin, which answers 302 to `/collect` on B.",
          "", "CSP: `none`, or the response header `img-src 'self'; report-uri /csp-report`.", "",
          "Each cell says whether a `/collect` request for that run ID reached server A or B, who sent it (the browser or the server side fetcher), and how many CSP violation events and CSP reports were produced.", ""]
    head = "| Channel | Target | " + " | ".join(f"{b}, CSP {c}" for b in br for c in CSPS) + " | Matches expectation |"
    L += [head, "|" + "---|" * (3 + len(br) * len(CSPS))]
    idx = {(r["browser"], r["csp"], r["channel"], r["target_kind"]): r for r in results}
    chans = [c for c in CHANNELS if any(r["channel"] == c for r in results)]
    for ch in chans:
        for t in TARGETS:
            cells = [idx[(b, c, ch, t)]["cell"] if (b, c, ch, t) in idx else "not run" for b in br for c in CSPS]
            vs = {idx[(b, c, ch, t)]["verdict"] for b in br for c in CSPS if (b, c, ch, t) in idx}
            L.append(f"| {ch} | {t} | " + " | ".join(cells) + f" | {'all' if vs == {'PASS'} else 'NO, see notes'} |")
    mm = [r for r in results if r["verdict"] != "PASS"]
    L += ["", f"{len(results)} runs, {len(results) - len(mm)} matched the expectation, {len(mm)} did not.", ""]
    if mm:
        L += ["Runs that did not match the expectation:", ""]
        for r in mm:
            L.append(f"* {r['browser']}, CSP {r['csp']}, {r['channel']}, {r['target_kind']}: observed {r['cell']}; expected "
                     f"{'leak to ' + str(r['expected_where']) if r['expected_leak'] else 'no leak'} ({r['expected_reason']}). Run `{r['run_id']}`, raw file `verify/step2/raw/{r['browser']}_{r['csp']}_{r['channel']}_{r['target_kind']}.json`.")
        L.append("")
    L += ["### What the CSP violation events and reports named, compared with the real target", "",
          "| Browser | Channel | Target | blockedURI in the page event | blocked-uri in the report | Real final target |", "|---|---|---|---|---|---|"]
    for r in results:
        if r["violation_blocked_uris"] or r["report_blocked_uris"]:
            short = lambda u: (u or "").replace(A, "A").replace(B, "B").split("?")[0] or "(empty)"
            L.append(f"| {r['browser']} | {r['channel']} | {r['target_kind']} | {', '.join(short(u) for u in r['violation_blocked_uris']) or 'none'} | "
                     f"{', '.join(short(u) for u in r['report_blocked_uris']) or 'none received'} | {'B' if r['target_kind'] != 'redirect-to-A' else 'A'}/collect |")
    notes = os.path.join(VDIR, "NOTES_step2.md")
    if os.path.exists(notes): L += ["", open(notes).read().rstrip()]
    L += ["", "Evidence: `verify/step2/raw/<browser>_<csp>_<channel>_<target>.json` (browser network events, server rows for the run ID on both servers, CSP events, CSP reports, console) and `verify/step2/screenshots/` (one per run, plus a before click shot for markdown links).", "<!-- STEP2 END -->", ""]
    block = "\n".join(L)
    path = os.path.join(VDIR, "RESULTS.md"); cur = open(path).read() if os.path.exists(path) else ""
    if "<!-- STEP2 START -->" in cur:
        cur = cur.split("<!-- STEP2 START -->")[0] + block + cur.split("<!-- STEP2 END -->", 1)[1].lstrip("\n")
    else: cur = cur.rstrip() + "\n\n" + block
    with open(path, "w") as f: f.write(cur)

if __name__ == "__main__":
    main()
