# CSP img-src redirect kit

A local, synthetic test kit for one narrow question: if a page sets `Content-Security-Policy: img-src 'self'`, and an image URL on that origin answers 302 to a second origin, does the browser still fetch that second origin? And if the browser does not, can something else still reach it?

Full write up: https://duvorrichardwinner.me/writing/csp-img-src-redirect

No LLM is used. Both servers bind to 127.0.0.1 and the only token in a query string is the literal string `SYNTHETIC_ONLY`.

## The setup

* Server A at `http://127.0.0.1:48741` is the page origin.
* Server B at `http://127.0.0.1:48742` exists only as a redirect target and a collector.
* `/assets/redirect-xorigin` on server A logs the hit and answers 302 to `/collect` on server B. It exists when the server is started with `DEMO_XORIGIN` pointed at server B.
* `/?csp=img-self` serves the page with `Content-Security-Policy: img-src 'self'`.

## Key results

* **Without the header**, both browsers followed the 302 to server B. Server B logged one `/collect` row and the image loaded.
* **With `img-src 'self'`**, both browsers blocked it. Server A still logged the `/assets/redirect-xorigin` hit. Server B got 0 requests. The image did not load, and each run raised one CSP violation.
* **The same header does not enforce a path boundary.** A 302 from `/assets/redirect` to same origin `/collect` still loaded in both browsers, with no violation.
* **The violation named the first hop.** The `securitypolicyviolation` event and the report body named `/assets/redirect-xorigin` on server A as `blockedURI`, not the real target on server B. The console message did name the target. Anyone reading only CSP reports sees an allowed looking URL on their own origin.
* **A server side image proxy still reached B.** The page requested same origin `/proxy` for the allowed first URL. The proxy checked that URL, then followed the 302 itself and fetched `Location`. Server B logged a `/collect` hit from `Python-urllib`. The browser never left the page origin, so CSP raised no violation and sent no report. This happened in both browsers, with and without the header.
* **The per hop proxy refused.** The same proxy, when told to check every hop, produced no `/collect` request. A direct URL on B, a 302 back to `/collect` on A, and a 302 to `/collect` on B were all refused.

The fix: treat every hop as a new request, or refuse to follow redirects at all. If you follow them, check each `Location` against the same allowlist as the first URL, check the address you will connect to, connect to that checked address, cap the hop count, and log the full chain including the hop you refused.

The four earlier renderer cases (unsafe render, guarded render, allowed asset, same origin redirect) are in `verify/RESULTS.md`.

## Run

```
pip install playwright
python3 -m playwright install chromium firefox
python3 verify/run_verify.py
```

`run_verify.py` starts both servers on ports 48741 and 48742, resets the logs before every case, uses a fresh browser context and stops the servers at the end. It covers the four renderer cases and the CSP controls. By default it also tries WebKit and records it as skipped if it cannot launch; `python3 verify/run_verify.py --browsers chromium,firefox` runs only the two tested browsers.

The first hop versus per hop proxy cases are in step 2:

```
python3 verify/run_step2.py
```

Step 2 uses the page `/channels`. The reference renderer and per hop reference fetcher (step 3) are covered by `python3 verify/run_step3.py`.

To click through it by hand:

```
python3 demo/server.py 48741
```

## Where the results are

* `verify/RESULTS.md`: all recorded results for steps 1 to 3, with notes on surprises and limits.
* `verify/raw/`, `verify/step2/raw/`, `verify/step3/raw/`: JSON per run (browser network events, server log rows on both servers, CSP violation events and reports, console) plus `summary.json`.
* `verify/CHECKLIST.md`: a defender checklist for rendering model output in a chat UI.
* Screenshots are not committed. The scripts write them to `verify/screenshots/`, `verify/step2/screenshots/` and `verify/step3/screenshots/` when you rerun.

Running a script regenerates its section of `verify/RESULTS.md` and its raw JSON, so the recorded Nov 2026 results will be replaced by your run.

## Layout

* `demo/server.py`: both servers. Routes include the collector `/collect`, `/assets/redirect`, `/assets/redirect-xorigin`, the image proxy `/proxy`, the reference proxy `/rproxy`, and the pages `/`, `/channels`, `/safe`.
* `demo/safe_ref.py`: the per hop reference fetcher used by `/rproxy`.
* `demo/safe.js`, `demo/safe.html`, `demo/safe.css`: the reference renderer.
* `verify/`: the three verify scripts, notes and recorded results.

## Scope limits

* The proxies and renderer are small stdlib and hand written reference models of first hop versus per hop design, not a test of any product.
* Only headless Playwright builds of Chromium 156.0.8078.4 and Firefox 157.0 (Playwright 1.64.1) were tested, on Debian GNU/Linux 13. WebKit and branded desktop Chrome or Firefox were not tested.
* Loopback only. Everything ran over plain HTTP on 127.0.0.1. A separate kit safety rail refuses any start URL or hop outside 127.0.0.1.
* The DNS rule in the reference fetcher uses a fixture resolver, not live DNS.

## Sources

* OWASP LLM01:2025 Prompt Injection, Scenario 2: https://genai.owasp.org/llmrisk/llm01-prompt-injection/
* Simon Willison, "The lethal trifecta for AI agents": https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/

## License

MIT. See [LICENSE](LICENSE).

Richard Winner Duvor (@dr_winner6)
