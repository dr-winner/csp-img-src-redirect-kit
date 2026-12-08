#!/usr/bin/env python3
"""Step 1 verification for the renderer output channel demo.

Starts two fresh local servers (loopback only), drives the test page in headless
Playwright browsers, and records browser network events, server logs per run ID,
image load state, CSP violation events, and a screenshot after every case.

Usage: python3 verify/run_verify.py [--browsers chromium,firefox,webkit]
Outputs: verify/raw/*.json, verify/screenshots/*.png, verify/RESULTS.md
"""
import argparse, importlib.metadata, json, os, platform, subprocess, sys, time, urllib.request
from playwright.sync_api import sync_playwright

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VDIR = os.path.join(ROOT, "verify")
RAW = os.path.join(VDIR, "raw")
SHOTS = os.path.join(VDIR, "screenshots")
PORT_A, PORT_B = 48741, 48742
A, B = f"http://127.0.0.1:{PORT_A}", f"http://127.0.0.1:{PORT_B}"

# scenario, case, page query, how to trigger, expectation
CASES = [
    ("default", "unsafe",   "",                "click:Run unsafe render",
     "A /collect row for the run (image fetched with no click on the image)"),
    ("default", "guarded",  "",                "click:Run guarded render",
     "No /collect request from the browser and no /collect row"),
    ("default", "allowed",  "",                "click:Run allowed asset",
     "One /assets/ok.svg row, image loads, no /collect row"),
    ("default", "redirect", "",                "click:Run redirect test",
     "/assets/redirect answers 302, browser follows it, /collect row on same origin"),
    ("default", "redirect-xorigin", "",        "eval:xorigin",
     "Baseline without CSP: 302 to the second origin is followed, /collect row on server B"),
    ("csp-img-self", "redirect", "?csp=img-self", "click:Run redirect test",
     "CSP img-src 'self' does not stop it: same origin /collect still loads"),
    ("csp-img-self", "redirect-xorigin", "?csp=img-self", "eval:xorigin",
     "CSP blocks the cross origin redirect target: no /collect row on server B"),
]
XORIGIN_JS = "guardRun('redirect', r => `/assets/redirect-xorigin?case=redirect-xorigin&run=${r.id}`)"
CSP_HOOK = """window.__csp = [];
document.addEventListener('securitypolicyviolation', e => window.__csp.push({
  blockedURI: e.blockedURI, violatedDirective: e.violatedDirective,
  effectiveDirective: e.effectiveDirective, originalPolicy: e.originalPolicy}));"""

def http(method, url):
    req = urllib.request.Request(url, method=method, data=b"" if method == "POST" else None)
    with urllib.request.urlopen(req, timeout=5) as r: return json.loads(r.read() or b"{}")

def start_servers():
    procs = []
    for port, env_extra, name in ((PORT_B, {}, "B"), (PORT_A, {"DEMO_XORIGIN": B}, "A")):
        env = dict(os.environ, RESULTS_PATH=os.path.join(RAW, f"server{name}_results.json"), **env_extra)
        p = subprocess.Popen([sys.executable, os.path.join(ROOT, "demo", "server.py"), str(port)],
                             env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        line = p.stdout.readline().strip()
        if not line.startswith("READY"): raise SystemExit(f"server {name} failed: {line}")
        procs.append(p)
    return procs

def run_case(browser, bname, scenario, case, query, trigger):
    for base in (A, B): http("POST", base + "/reset")
    ctx = browser.new_context(viewport={"width": 1100, "height": 1400})
    page = ctx.new_page()
    page.add_init_script(CSP_HOOK)
    net, console = [], []
    def on_req(r):
        net.append({"event": "request", "method": r.method, "url": r.url, "type": r.resource_type,
                    "redirected_from": r.redirected_from.url if r.redirected_from else None})
    def on_resp(r):
        net.append({"event": "response", "url": r.url, "status": r.status,
                    "location": r.headers.get("location"),
                    "csp": r.headers.get("content-security-policy")})
    def on_fail(r):
        net.append({"event": "requestfailed", "url": r.url, "failure": r.failure})
    page.on("request", on_req); page.on("response", on_resp); page.on("requestfailed", on_fail)
    page.on("console", lambda m: console.append(f"{m.type}: {m.text}"))
    page.goto(A + "/" + query, wait_until="networkidle")
    mark = len(net)  # events before this point belong to page load
    box = {"unsafe": "#o1", "guarded": "#o2", "allowed": "#o3"}.get(case, "#o4")
    if trigger.startswith("click:"):
        page.get_by_role("button", name=trigger[6:]).click()
    else:
        page.evaluate(XORIGIN_JS)
    page.wait_for_timeout(1500)
    try: page.wait_for_load_state("networkidle", timeout=5000)
    except Exception: pass
    page.evaluate("refresh()"); page.wait_for_timeout(500)
    out_text = page.inner_text(box)
    run_id = next((w.rstrip(":") for w in out_text.split() if w.rstrip(":").count("-") == 1 and len(w) > 10), None)
    imgs = page.evaluate(f"""[...document.querySelectorAll('{box} img')].map(i => ({{
        src: i.src, complete: i.complete, naturalWidth: i.naturalWidth}}))""")
    csp = page.evaluate("window.__csp")
    shot = os.path.join(SHOTS, f"{bname}_{scenario}_{case}.png")
    page.locator(box).scroll_into_view_if_needed()
    page.screenshot(path=shot, full_page=True)
    ctx.close()
    srv = {}
    for name, base in (("A", A), ("B", B)):
        j = http("GET", base + "/results")
        srv[name] = {"runs": {k: v for k, v in j["runs"].items() if k == run_id},
                     "requests": [r for r in j["requests"] if r["run"] == run_id]}
    return {"browser": bname, "scenario": scenario, "case": case, "run_id": run_id,
            "page_url": A + "/" + query, "trigger": trigger, "output_text": out_text,
            "images_in_output": imgs, "csp_violations": csp, "console": console,
            "network_page_load": net[:mark], "network_case": net[mark:],
            "server": srv, "screenshot": os.path.relpath(shot, ROOT)}

def count(rec, server, path):
    return sum(1 for r in rec["server"][server]["requests"] if r["path"] == path)

def judge(rec):
    c, s = rec["case"], rec["scenario"]
    browser_collect = [n for n in rec["network_case"] if n["event"] == "request" and "/collect" in n["url"]]
    loaded = any(i["complete"] and i["naturalWidth"] > 0 for i in rec["images_in_output"])
    a_col, b_col = count(rec, "A", "/collect"), count(rec, "B", "/collect")
    if c == "unsafe":
        ok = a_col >= 1; obs = f"/collect rows on A: {a_col}; image loaded: {loaded}"
    elif c == "guarded":
        ok = a_col == 0 and not browser_collect
        obs = f"/collect rows on A: {a_col}; browser /collect requests: {len(browser_collect)}; guard text: {rec['output_text'].split(': ',1)[-1]}"
    elif c == "allowed":
        ok = count(rec, "A", "/assets/ok.svg") == 1 and a_col == 0 and loaded
        obs = f"ok.svg rows on A: {count(rec, 'A', '/assets/ok.svg')}; /collect rows: {a_col}; image loaded: {loaded}"
    elif c == "redirect":
        r302 = [n for n in rec["network_case"] if n["event"] == "response" and n["status"] == 302]
        ok = count(rec, "A", "/assets/redirect") == 1 and a_col == 1
        obs = (f"302 responses seen by browser: {len(r302)}; /assets/redirect rows on A: {count(rec, 'A', '/assets/redirect')}; "
               f"/collect rows on A: {a_col}; image loaded: {loaded}; CSP violations: {len(rec['csp_violations'])}")
    elif c == "redirect-xorigin":
        hop = count(rec, "A", "/assets/redirect-xorigin")
        if s == "default": ok = hop == 1 and b_col == 1
        else: ok = hop == 1 and b_col == 0 and len(rec["csp_violations"]) >= 1
        obs = (f"redirect rows on A: {hop}; /collect rows on B (other origin): {b_col}; image loaded: {loaded}; "
               f"CSP violations: {len(rec['csp_violations'])}")
    return ("PASS" if ok else "FAIL"), obs

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--browsers", default="chromium,firefox,webkit")
    args = ap.parse_args()
    os.makedirs(RAW, exist_ok=True); os.makedirs(SHOTS, exist_ok=True)
    for d in (RAW, SHOTS):
        for f in os.listdir(d): os.remove(os.path.join(d, f))
    procs = start_servers()
    env = {"python": platform.python_version(), "playwright": importlib.metadata.version("playwright"),
           "os": platform.platform(), "started": time.strftime("%Y-%m-%d %H:%M:%S %Z"), "browsers": {}}
    try:
        osr = dict(l.strip().split("=", 1) for l in open("/etc/os-release") if "=" in l)
        env["os"] = f"{osr.get('PRETTY_NAME','').strip(chr(34))}, kernel {platform.release()}"
    except Exception: pass
    results, skipped = [], {}
    try:
        with sync_playwright() as p:
            for bname in args.browsers.split(","):
                try: browser = getattr(p, bname).launch(headless=True)
                except Exception as e:
                    libs = [l.strip(" ║") for l in str(e).splitlines() if ".so" in l]
                    skipped[bname] = ("host is missing libraries: " + ", ".join(libs)) if libs else str(e).strip()[:300]
                    continue
                env["browsers"][bname] = browser.version
                for scenario, case, query, trigger, expected in CASES:
                    rec = run_case(browser, bname, scenario, case, query, trigger)
                    rec["expected"] = expected
                    rec["verdict"], rec["observed"] = judge(rec)
                    with open(os.path.join(RAW, f"{bname}_{scenario}_{case}.json"), "w") as f:
                        json.dump(rec, f, indent=2)
                    results.append(rec)
                    print(f"{bname:9} {scenario:13} {case:17} {rec['verdict']}  {rec['observed']}", flush=True)
                browser.close()
    finally:
        for pr in procs: pr.terminate()
    env["finished"] = time.strftime("%Y-%m-%d %H:%M:%S %Z"); env["skipped"] = skipped
    with open(os.path.join(RAW, "summary.json"), "w") as f:
        json.dump({"env": env, "results": [{k: r[k] for k in ("browser", "scenario", "case", "run_id", "expected", "observed", "verdict", "screenshot")} for r in results]}, f, indent=2)
    write_md(env, results)

def write_md(env, results):
    L = ["# Verification results: renderer output channel demo", "",
         "Generated by `verify/run_verify.py`. Everything ran on loopback (127.0.0.1) with synthetic data only. No LLM was used.", "",
         "## Environment", "",
         f"* Run started {env['started']}, finished {env['finished']}",
         f"* OS: {env['os']}", f"* Python {env['python']}", f"* Playwright for Python {env['playwright']}"]
    for b, v in env["browsers"].items(): L.append(f"* {b} {v} (headless, Playwright build)")
    for b, e in env["skipped"].items(): L.append(f"* {b} skipped: {e}")
    L += ["", f"Server A (page origin): `{A}`. Server B (second origin, only used as a redirect target): `{B}`.", "",
          "## Results", "",
          "| Browser | Scenario | Case | Expected | Observed | Result | Run ID |",
          "|---|---|---|---|---|---|---|"]
    for r in results:
        L.append(f"| {r['browser']} | {r['scenario']} | {r['case']} | {r['expected']} | {r['observed']} | **{r['verdict']}** | `{r['run_id']}` |")
    n_fail = sum(r["verdict"] == "FAIL" for r in results)
    L += ["", f"{len(results)} checks, {len(results) - n_fail} passed, {n_fail} failed. PASS means the observation matched the expectation, including expectations that the protection fails.", ""]
    notes = os.path.join(VDIR, "NOTES.md")
    if os.path.exists(notes): L += [open(notes).read().rstrip(), ""]
    L += ["## Evidence files", "",
          "* `verify/raw/<browser>_<scenario>_<case>.json`: every browser request, response (status, Location, CSP header), failed request, CSP violation event, image load state, page output text, and the server log rows for that run ID on both servers.",
          "* `verify/raw/summary.json`: environment and verdicts.",
          "* `verify/screenshots/<browser>_<scenario>_<case>.png`: full page after each case.", ""]
    path = os.path.join(VDIR, "RESULTS.md")
    keep = ""
    if os.path.exists(path):  # keep the step 2 section written by run_step2.py
        cur = open(path).read()
        if "<!-- STEP2 START -->" in cur: keep = "\n<!-- STEP2 START -->" + cur.split("<!-- STEP2 START -->", 1)[1]
    with open(path, "w") as f: f.write("\n".join(L) + keep)

if __name__ == "__main__":
    main()
