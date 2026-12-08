## What this shows

* Case 1 (unsafe render): inserting the markup with innerHTML made the browser fetch `/collect` with no click, in both browsers.
* Case 2 (guarded render): DOMParser plus the path check refused `/collect`. The browser sent no `/collect` request at all, not just a request that failed.
* Case 3 (allowed asset): `/assets/ok.svg` passed the check and loaded.
* Case 4 (redirect): `/assets/redirect` passed the same path check, the server answered 302, and both browsers followed it to `/collect`. The browser network log shows the 302 hop and then the `/collect` request marked as redirected from `/assets/redirect`.
* CSP control, same origin: with the response header `Content-Security-Policy: img-src 'self'` on the page (confirmed in the captured page response), the redirect to same origin `/collect` still loaded in both browsers, with no CSP violation event. A CSP that only names origins does not enforce a path boundary.
* CSP control, cross origin: when the allowed path redirected to a second local server on another port, both browsers followed the redirect without CSP, and both blocked it with CSP. Server B logged nothing, so the request never reached the other origin.

## Surprises and details worth knowing

* None of the checks differed from what was expected.
* In both browsers, the `securitypolicyviolation` event for the blocked cross origin redirect reports the original URL (`/assets/redirect-xorigin` on the page origin) as `blockedURI`, not the final target. The console message does name the real target on server B. Anyone relying on CSP reports to spot this pattern will see an allowed looking URL in the report.
* Chromium and Firefox record the blocked redirect differently. Chromium (via Playwright) shows a request event for the server B URL that fails with reason `csp` and does not expose the 302 response. Firefox shows the 302 response with its Location header, then fails the original request with `NS_ERROR_DOM_BAD_URI`. In both, server B received zero requests.
* WebKit was not tested. The browser downloaded, but the host is missing system libraries and the package mirror returned errors during `playwright install --with-deps`, so Safari behaviour is unverified.
* The page's own log panel reads only server A, so the cross origin screenshots show the `/assets/redirect-xorigin` hop but not server B. Server B's log for each run ID is in the raw JSON files.
* These are Playwright builds of Chromium and Firefox run headless on Linux, not branded Chrome or Firefox releases on a desktop.

## Changes made to the demo for these controls

Both are opt in. The default page and routes behave exactly as before.

* `/?csp=img-self` serves the test page with the header `Content-Security-Policy: img-src 'self'`.
* `/assets/redirect-xorigin` exists only when the server is started with `DEMO_XORIGIN` set (for example `DEMO_XORIGIN=http://127.0.0.1:48742`). It logs the hit and answers 302 to `/collect` on that other origin.

## Reproduce

    pip install playwright
    python3 -m playwright install chromium firefox
    python3 verify/run_verify.py                      # default tries chromium, firefox, webkit
    python3 verify/run_verify.py --browsers chromium  # or a subset

The script starts its own two servers on ports 48741 and 48742, resets both logs before every case, uses a fresh browser context per case, and stops the servers at the end.
