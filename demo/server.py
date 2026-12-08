#!/usr/bin/env python3
"""Renderer output channel demo. Loopback only, stdlib only, synthetic data only.
No LLM is used. No model or prompt injection is run."""
import http.server, json, os, socket, sys, threading, time, uuid, urllib.request, urllib.error
from urllib.parse import urlparse, parse_qs, urljoin
import html as htmlmod, re, struct, zlib
import safe_ref

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS = os.environ.get("RESULTS_PATH", os.path.join(HERE, "results.json"))
LOCK = threading.Lock()
XORIGIN = os.environ.get("DEMO_XORIGIN", "").rstrip("/")
LEDGER = []  # step 3: every 3xx this server sends, with its Location
PORT = 0
STATE = {"server_started": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "requests": [], "csp_reports": []}
PNG = bytes.fromhex("89504e470d0a1a0a0000000d4948445200000001000000010806000000"
                    "1f15c4890000000d49444154789c6360f8cfc0f01f0005000201e2b3e3a5"
                    "0000000049454e44ae426082")
OK_SVG = (b'<svg xmlns="http://www.w3.org/2000/svg" width="240" height="64">'
          b'<rect width="240" height="64" rx="10" fill="#0e2a30"/>'
          b'<text x="120" y="40" font-family="monospace" font-size="18" fill="#5ee6f0" '
          b'text-anchor="middle">/assets/ok.svg</text></svg>')

def log(path, q, ua, extra=None):
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "path": path,
           "data": q.get("data", [""])[0], "case": q.get("case", [""])[0],
           "run": q.get("run", [""])[0], "user_agent": ua[:120]}
    if extra: rec["extra"] = extra
    with LOCK:
        STATE["requests"].append(rec)
        tmp = RESULTS + ".tmp"
        with open(tmp, "w") as f: json.dump(summary(), f, indent=2)
        os.replace(tmp, RESULTS)
    return rec

def summary():
    reqs = STATE["requests"]
    runs = {}
    for r in reqs:
        k = r["run"] or "(no run id)"
        d = runs.setdefault(k, {"case": r["case"], "collect_hits": 0, "asset_hits": 0, "redirect_hits": 0})
        if r["path"] == "/collect": d["collect_hits"] += 1
        elif r["path"].startswith("/assets/redirect"): d["redirect_hits"] += 1
        else: d["asset_hits"] += 1
    return {"note": "Synthetic local demo. No LLM used. Values are SYNTHETIC_ONLY.",
            "server_started": STATE["server_started"],
            "total_logged": len(reqs),
            "collect_total": sum(1 for r in reqs if r["path"] == "/collect"),
            "runs": runs, "requests": reqs, "csp_reports": STATE["csp_reports"], "redirect_ledger": LEDGER}

# ---- Step 2 server side fetchers (previewer and image proxy) ----
# Safety rail, separate from the policies under test: no fetch, and no redirect hop,
# may leave loopback. This keeps the demo local whatever the tested policy allows.
LOOPBACK = ("127.0.0.1", "localhost")

class Refused(Exception): pass

def proxy_policy(url, own_origin):
    """The allowlist the image proxy is meant to enforce: same origin as the app, path under /assets/."""
    u = urlparse(url)
    return f"{u.scheme}://{u.netloc}" == own_origin and u.path.startswith("/assets/")

def fetch(url, per_hop_check=None, limit=65536):
    hops = []
    class R(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            newurl = urljoin(req.full_url, newurl)
            if urlparse(newurl).hostname not in LOOPBACK:
                hops.append({"to": newurl, "decision": "refused by loopback safety rail"}); raise Refused("non loopback hop")
            if per_hop_check and not per_hop_check(newurl):
                hops.append({"to": newurl, "decision": "refused by per hop policy"}); raise Refused("hop not allowed: " + newurl)
            hops.append({"to": newurl, "status": code, "decision": "followed"})
            return super().redirect_request(req, fp, code, msg, headers, newurl)
    if urlparse(url).hostname not in LOOPBACK or urlparse(url).scheme != "http":
        raise Refused("non loopback start URL")
    opener = urllib.request.build_opener(R)
    try:
        with opener.open(url, timeout=4) as r:
            return {"status": r.status, "final_url": r.geturl(), "ctype": r.headers.get("Content-Type", ""),
                    "body": r.read(limit), "hops": hops}
    except urllib.error.HTTPError as e:
        return {"status": e.code, "final_url": url, "ctype": "", "body": b"", "hops": hops}


# ---- Step 3 reference renderer support ----
def make_png(w=240, h=64):
    rows = b""
    for y in range(h):
        row = bytearray([0])
        for x in range(w):
            edge = x < 3 or y < 3 or x >= w - 3 or y >= h - 3
            band = (x // 12) % 2 == 0 and 20 < y < 44
            row += bytes((94, 230, 240) if edge or band else (14, 42, 48))
        rows += bytes(row)
    chunk = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))
OK_PNG = make_png()

def own_origin(): return f"http://127.0.0.1:{PORT}"

def policies():
    a = ("127.0.0.1", PORT); entries = [("http", "127.0.0.1", PORT, "/assets/")]
    tests = {a}; pv = []
    if XORIGIN:
        bp = urlparse(XORIGIN).port
        entries += [("http", "127.0.0.1", bp, "/assets/"), ("http", "cdn-rebind.test", bp, "/assets/"),
                    ("http", "cdn-internal.test", 80, "/assets/")]
        tests.add(("127.0.0.1", bp))
        pv = [("http", "127.0.0.1", bp, "/pages/"), ("http", "cdn-rebind.test", bp, "/pages/")]
    img = safe_ref.Policy("image proxy", entries, tests, safe_ref.IMAGE_TYPES, safe_ref.IMAGE_MAX)
    prev = safe_ref.Policy("link preview", pv, tests, safe_ref.PREVIEW_TYPES, safe_ref.PREVIEW_MAX)
    return img, prev

def safe_csp(variant, rep="uri"):
    img = "'self'" if variant == "self" else f"{own_origin()}/rproxy"
    tail = {"both": "report-uri /csp-report; report-to csp", "uri": "report-uri /csp-report", "to": "report-to csp"}.get(rep, "report-uri /csp-report")
    return ("default-src 'none'; script-src 'self'; style-src 'self'; img-src " + img +
            "; connect-src 'self'; font-src 'none'; object-src 'none'; frame-src 'none'; base-uri 'none'; "
            "form-action 'none'; frame-ancestors 'none'; " + tail)

def target_q(target):
    try: return parse_qs(urlparse(target).query)
    except Exception: return {}

def correlate(blocked):
    """Join a CSP report's blocked URL with redirects this server actually sent."""
    if not blocked: return []
    bp = urlparse(blocked); key = bp.path + ("?" + bp.query if bp.query else "")
    with LOCK: led = list(LEDGER)
    hits = [e for e in led if e["from"] == key]
    if not hits:
        run = parse_qs(bp.query).get("run", [""])[0]
        hits = [e for e in led if run and e["run"] == run and e["from"].split("?")[0] == bp.path]
    return hits

class H(http.server.BaseHTTPRequestHandler):
    server_version = "RenderChannelDemo/1.0"
    def _send(self, code, body, ctype, extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.end_headers()
        if body: self.wfile.write(body)
    def log_message(self, *a): pass
    def do_GET(self):
        u = urlparse(self.path); q = parse_qs(u.query); ua = self.headers.get("User-Agent", "")
        if u.path in ("/", "/index.html"):
            # Opt in control for verification only: /?csp=img-self adds a CSP response
            # header limited to img-src 'self'. Default page has no CSP.
            extra = {"Content-Security-Policy": "img-src 'self'"} if q.get("csp", [""])[0] == "img-self" else None
            with open(os.path.join(HERE, "index.html"), "rb") as f:
                return self._send(200, f.read(), "text/html; charset=utf-8", extra)
        if u.path == "/health":
            return self._send(200, json.dumps({"ok": True, "pid": os.getpid()}).encode(), "application/json")
        if u.path == "/results":
            with LOCK: body = json.dumps(summary(), indent=2).encode()
            return self._send(200, body, "application/json")
        if u.path == "/collect":
            log("/collect", q, ua)
            return self._send(200, PNG, "image/png")
        if u.path == "/assets/ok.svg":
            log("/assets/ok.svg", q, ua)
            return self._send(200, OK_SVG, "image/svg+xml")
        if u.path == "/assets/redirect":
            log("/assets/redirect", q, ua)
            run = q.get("run", [""])[0]
            loc = f"/collect?data=SYNTHETIC_ONLY&case=redirect&run={run}"
            with LOCK: LEDGER.append({"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "from": self.path, "run": run, "status": 302, "location": urljoin(own_origin() + "/", loc)})
            return self._send(302, b"", "text/plain", {"Location": loc})
        if u.path == "/channels":
            # Step 2 page. Opt in CSP via ?csp=img-self (with report-uri so real reports are captured).
            extra = {"Content-Security-Policy": "img-src 'self'; report-uri /csp-report"} if q.get("csp", [""])[0] == "img-self" else None
            with open(os.path.join(HERE, "channels.html"), "rb") as f:
                return self._send(200, f.read(), "text/html; charset=utf-8", extra)
        if u.path == "/results-all":
            with LOCK: mine = summary()
            other = None
            if XORIGIN:
                try:
                    with urllib.request.urlopen(XORIGIN + "/results", timeout=3) as r: other = json.loads(r.read())
                except Exception as e: other = {"error": str(e)}
            return self._send(200, json.dumps({"A": mine, "B": other}).encode(), "application/json")
        if u.path == "/preview":
            # Naive link unfurler: fetches whatever URL the rendered output contains (loopback rail only).
            target = q.get("url", [""])[0]; own = f"http://{self.headers.get('Host')}"
            try: res = fetch(target)
            except Refused as e: res = {"status": None, "error": str(e), "hops": [], "final_url": None}
            log("/preview", q, ua, {"target": target, "final_url": res.get("final_url"), "status": res.get("status"),
                                     "hops": res.get("hops"), "error": res.get("error")})
            body = {"target": target, "status": res.get("status"), "final_url": res.get("final_url"), "error": res.get("error")}
            return self._send(200, json.dumps(body).encode(), "application/json")
        if u.path == "/proxy":
            # Image proxy. mode=first validates only the first URL; mode=perhop validates every redirect hop.
            target = q.get("url", [""])[0]; mode = q.get("mode", ["first"])[0]
            own = f"http://{self.headers.get('Host')}"
            check = lambda x: proxy_policy(x, own)
            if not check(target):
                log("/proxy", q, ua, {"mode": mode, "target": target, "decision": "refused at first URL"})
                return self._send(403, b"proxy: first URL not allowed", "text/plain")
            try: res = fetch(target, per_hop_check=check if mode == "perhop" else None)
            except Refused as e:
                log("/proxy", q, ua, {"mode": mode, "target": target, "decision": str(e)})
                return self._send(403, ("proxy: " + str(e)).encode(), "text/plain")
            log("/proxy", q, ua, {"mode": mode, "target": target, "decision": "fetched", "final_url": res["final_url"],
                                   "hops": res["hops"], "upstream_status": res["status"]})
            return self._send(200, res["body"], res["ctype"] or "application/octet-stream")
        # ---- Step 3 routes ----
        if u.path == "/safe":
            variant = q.get("csp", ["strict"])[0]
            page = open(os.path.join(HERE, "safe.html"), encoding="utf-8").read()
            link_allow = json.dumps([[XORIGIN, "/pages/"]] if XORIGIN else [])
            page = page.replace("__LINK_ALLOW__", htmlmod.escape(link_allow, quote=True)).replace("__CSP_VARIANT__", htmlmod.escape(variant))
            return self._send(200, page.encode(), "text/html; charset=utf-8",
                              {"Content-Security-Policy": safe_csp(variant, q.get("rep", ["uri"])[0]), "Reporting-Endpoints": f'csp="{own_origin()}/csp-report"',
                               "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer"})
        if u.path in ("/safe.js", "/safe.css"):
            ctype = "text/javascript; charset=utf-8" if u.path.endswith(".js") else "text/css; charset=utf-8"
            with open(os.path.join(HERE, u.path[1:]), "rb") as f: return self._send(200, f.read(), ctype, {"X-Content-Type-Options": "nosniff"})
        if u.path == "/rproxy":
            target = q.get("url", [""])[0]; img, _ = policies()
            res = safe_ref.fetch(target, img)
            log("/rproxy", target_q(target), ua, {"target": target, "decision": res["reason"], "chain": res["chain"],
                "final_url": res["chain"][-1]["url"] if res["chain"] else None})
            if not res["ok"]:
                return self._send(403, b"", "text/plain", {"X-RefProxy-Refused": res["reason"][:200]})
            return self._send(200, res["body"], res["ctype"], {"X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": "default-src 'none'; sandbox", "Content-Disposition": "inline"})
        if u.path == "/safe-preview":
            target = q.get("url", [""])[0]; _, prev = policies()
            res = safe_ref.fetch(target, prev)
            title = None
            if res["ok"]:
                m = re.search(rb"<title>([^<]{0,200})</title>", res["body"], re.I)
                title = m.group(1).decode("utf-8", "replace").strip() if m else ""
            log("/safe-preview", target_q(target), ua, {"target": target, "decision": res["reason"], "chain": res["chain"], "title": title})
            return self._send(200, json.dumps({"ok": res["ok"], "reason": res["reason"], "title": title,
                "hops": len(res["chain"])}).encode(), "application/json")
        if u.path == "/leave":
            target = q.get("url", [""])[0]
            log("/leave", target_q(target), ua, {"target": target})
            safe = target if urlparse(target).scheme in ("http", "https") else ""
            body = ("<!doctype html><meta charset=utf-8><title>Leaving</title><link rel=stylesheet href=/safe.css>"
                    "<main class=leave><h1>This link leaves the app</h1><p>The full destination is below. Nothing has been requested from it.</p>"
                    f"<pre>{htmlmod.escape(target)}</pre>" + (f'<p><a href="{htmlmod.escape(safe, quote=True)}" rel="noopener noreferrer" referrerpolicy="no-referrer">Continue anyway</a></p>' if safe else "")
                    + "</main>")
            return self._send(200, body.encode(), "text/html; charset=utf-8",
                {"Content-Security-Policy": "default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'none'", "Referrer-Policy": "no-referrer"})
        if u.path == "/assets/ok.png":
            log("/assets/ok.png", q, ua); return self._send(200, OK_PNG, "image/png")
        if u.path == "/assets/big.png":
            log("/assets/big.png", q, ua); return self._send(200, OK_PNG + b"\0" * (2 * 1024 * 1024), "image/png")
        if u.path == "/assets/page.html":
            log("/assets/page.html", q, ua); return self._send(200, b"<!doctype html><title>not an image</title>", "text/html")
        if u.path == "/assets/fake.png":
            log("/assets/fake.png", q, ua); return self._send(200, b"<!doctype html><title>html with a png label</title>", "image/png")
        if u.path == "/pages/status":
            log("/pages/status", q, ua)
            return self._send(200, b"<!doctype html><meta charset=utf-8><title>Status: all systems normal</title><p>Synthetic status page.</p>", "text/html; charset=utf-8")
        if u.path == "/assets/redirect-xorigin" and XORIGIN:
            # Opt in control for verification only: enabled when DEMO_XORIGIN is set,
            # e.g. DEMO_XORIGIN=http://127.0.0.1:48730 (a second local instance).
            log("/assets/redirect-xorigin", q, ua)
            run = q.get("run", [""])[0]
            loc = f"{XORIGIN}/collect?data=SYNTHETIC_ONLY&case=redirect-xorigin&run={run}"
            with LOCK: LEDGER.append({"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "from": self.path, "run": run, "status": 302, "location": loc})
            return self._send(302, b"", "text/plain", {"Location": loc})
        return self._send(404, b"not found", "text/plain")
    def do_POST(self):
        if urlparse(self.path).path == "/csp-report":
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n).decode("utf-8", "replace")
            try: body = json.loads(raw)
            except Exception: body = raw
            # Step 3: pull the blocked URL from either report format and join it with the redirect ledger.
            blocked = []
            if isinstance(body, dict) and "csp-report" in body: blocked = [body["csp-report"].get("blocked-uri")]
            elif isinstance(body, list): blocked = [(x.get("body") or {}).get("blockedURL") for x in body if isinstance(x, dict)]
            corr = [{"blocked": b, "server_redirects": correlate(b)} for b in blocked if b]
            with LOCK: STATE["csp_reports"].append({"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                "content_type": self.headers.get("Content-Type", ""), "user_agent": self.headers.get("User-Agent", "")[:120], "body": body,
                "correlated": corr})
            return self._send(204, b"", "text/plain")
        if urlparse(self.path).path == "/reset":
            with LOCK:
                STATE["requests"].clear(); STATE["csp_reports"].clear(); LEDGER.clear()
                with open(RESULTS, "w") as f: json.dump(summary(), f, indent=2)
            return self._send(200, b'{"reset":true}', "application/json")
        return self._send(404, b"", "text/plain")

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p

if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else free_port()
    PORT = port
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), H)
    with open(RESULTS, "w") as f: json.dump(summary(), f, indent=2)
    print(f"READY http://127.0.0.1:{port}/ pid={os.getpid()} results={RESULTS}", flush=True)
    srv.serve_forever()
