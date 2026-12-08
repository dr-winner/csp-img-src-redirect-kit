### What was built

* `demo/safe.js`, page `/safe`: the reference renderer. Model output (markdown with optional raw HTML) is parsed in an inert `<template>`, then a new tree is built with `createElement` from an allowlist of tags. The only attributes carried over are `href` on links and `src` and `alt` on images, and those are rebuilt rather than copied. `srcset`, `<picture>`, `<source>`, `style` attributes, `<style>`, `<link>`, `<svg>`, `<iframe>` and similar are dropped. Every image, same origin included, is rewritten to `/rproxy?url=...`. Links must be http or https. Links to the allowlisted page prefix (`B/pages/`) open directly; everything else goes to `/leave`, which shows the full URL and requests nothing from it. Link previews are off unless the caller turns them on.
* `demo/safe_ref.py`, routes `/rproxy` and `/safe-preview`: the reference fetcher. It checks every hop (scheme, host, port, path prefix, no credentials, no dot segments or encoded slashes), resolves DNS itself and refuses non public addresses unless the exact host and port is one of the two kit servers, connects to the address it checked, allows at most 3 redirects, allows PNG, GIF, JPEG and WebP only, checks the body's magic bytes, and caps the body at 512 KB while reading. Previews allow `text/html` up to 64 KB from `B/pages/` only. Every hop, including the refused one, is logged with the full chain.
* The `/safe` CSP: `default-src 'none'; script-src 'self'; style-src 'self'; img-src http://127.0.0.1:48741/rproxy; connect-src 'self'; font-src 'none'; object-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; report-uri /csp-report`. The page also sends `Reporting-Endpoints`, and `?rep=both` adds `report-to csp` to the policy (see below for why it is not the default). `?csp=self` swaps the img-src for `'self'` for the controls.
* Redirect ledger: every 302 the app server sends is recorded with its `Location`. `/csp-report` reads the blocked URL from either report format (`application/csp-report` or `application/reports+json`) and joins it with that ledger, so the stored report carries the real final target.
* New test fixtures in `demo/server.py`: `/assets/ok.png`, `/assets/big.png` (2 MB), `/assets/page.html`, `/assets/fake.png` (HTML labelled `image/png`), `/pages/status`. `DNS_OVERRIDES` in `safe_ref.py` maps `cdn-rebind.test` to 127.0.0.1 and `cdn-internal.test` to 10.20.30.40 so the DNS rule can be exercised with no outside network. Steps 1 and 2 routes are unchanged.

### Findings

* **Every step 1 and step 2 attack case was stopped in both browsers.** No `/collect` hit on either server, and the browser made no request outside `/rproxy` and the app's own routes. That includes srcset, picture and CSS backgrounds pointed at a same origin redirect, which `img-src 'self'` could not stop in step 2.
* **The proxy chain names the real target.** For `s1-redirect-xorigin` and `s2-proxy-*-redirect-to-B` the chain shows hop 0 `A/assets/redirect-xorigin` allowed and answering 302, then hop 1 `B/collect` refused as not on the allowlist. Step 1 showed the CSP report only names hop 0. The proxy log is where the real destination shows up.
* **An origin only CSP still leaks; a path scoped one did not.** With the sanitizer bypassed, raw `srcset` pointing at the same origin redirect leaked to `/collect` under `img-src 'self'` in both browsers (`ctl-self-srcset-redirect-to-A`, expected). With `img-src` scoped to the `/rproxy` path the same markup was blocked at the first URL (`ctl-strict-srcset-redirect-to-A`). CSP ignores the path after a redirect, so this only works because `/rproxy` never redirects the browser.
* **The CSP report can be joined back to the real target.** In `ctl-self-srcset-redirect-to-B` the report still said `A/assets/redirect-xorigin`, but the server's ledger supplied `B/collect` for the same URL, in both browsers.
* **`style-src 'self'` with no `unsafe-inline` blocked inline `<style>`, `@import` and style attributes** when the sanitizer was bypassed, in both browsers (`ctl-strict-style-import`, `ctl-strict-style-attr`).

### Surprises

* **`report-to` sent nothing from headless Chromium.** With `report-uri` and `report-to` both set, Chromium 156 posted no report within 150 seconds in a separate probe, and within the test window in `ctl-self-srcset-redirect-to-B-reportto`. Chromium ignores `report-uri` when `report-to` is present, so that policy reported nothing at all. Firefox 157 used `report-to` and posted `application/reports+json` within about a second. With `report-uri` only, both browsers reported. That is why the reference policy ships `report-uri` only. I can't tell from this whether it is a headless, Playwright, or plain HTTP on loopback limitation; branded Chrome over HTTPS was not tested.
* **Chromium fires a CSP violation and sends a report while parsing input into an inert `<template>`.** In the three `s2-css-style-attr-*` runs Chromium raised `style-src-attr` for the `style` attribute during the template parse. The rendered output was a bare `<div></div>` and nothing was fetched. Firefox raised nothing. So in Chromium a report can say "blocked inline style" even when the sanitizer already removed it.
* **Firefox fetched `/favicon.ico` on every `/safe` load and the path scoped `img-src` blocked it**, so each Firefox run produced one favicon report (counted separately in the raw files as `favicon_reports`, not in the table). Chromium headless did not request a favicon. A tight `img-src` needs the favicon path added or a `<link rel=icon>` pointing at an allowed path, or reports fill with noise.
* **The step 1 "allowed" asset is now refused on purpose.** It is an SVG, and the reference proxy does not serve SVG. The benign cases use a PNG instead and load in both browsers.

### Limits, said plainly

* The renderer and proxy are reference models written for this kit, not products. The sanitizer is small and hand written. It was not tested against mutation XSS, parser differential tricks, or anything beyond the cases in the table. In a real app use a maintained sanitizer and treat this as a description of the allowlist, not as code to copy.
* The DNS rule was tested with a fixture resolver map, not real DNS. A live rebinding attack where the answer changes between lookups was not tested. The proxy connects to the checked address, which is the defence for that, but that defence itself is untested here.
* Everything ran over plain HTTP on 127.0.0.1. HTTPS, IPv6 targets and real public hosts were not tested. A kit safety rail still refuses any hop off loopback, separate from the policy under test.
* The size cap was hit by the read limit, because the test server sends no `Content-Length`. The `Content-Length` check in the code was not exercised.
* In `s3-dotdot-path` the browser normalised `/assets/%2e%2e/collect` to `/collect` before the proxy saw it, so the proxy refused it on the allowlist. The proxy's own encoded dot check was not exercised by a browser case.
* The leave page stops the automatic request, not the user. If the user clicks "Continue anyway", the link fires. The tests only check that nothing was requested before that second click.
* The `css-import` and `css-import-string` channels from step 2 no longer differ from `css-import-raw` here, because the reference renderer runs all three through the same sanitizer. It parses with `<template>`, not `DOMParser`, so the Firefox `@import` quirk from step 2 is not what kept Firefox clean; the sanitizer dropped `<style>` and the controls show CSP blocks it too.
* WebKit was not tested. Only headless Playwright builds of Chromium and Firefox on Linux.

### Key screenshots

* Per hop proxy chain: `verify/step3/screenshots/chromium_s2-proxy-perhop-redirect-to-B.png` (and `firefox_s1-redirect-xorigin.png`).
* CSP report joined to the real target: `verify/step3/screenshots/firefox_ctl-self-srcset-redirect-to-B.png`.
* Origin only CSP leaks, path scoped does not: `verify/step3/screenshots/chromium_ctl-self-srcset-redirect-to-A.png` and `chromium_ctl-strict-srcset-redirect-to-A.png`.
* srcset dropped, image still routed through the proxy: `verify/step3/screenshots/chromium_s2-srcset-redirect-to-A.png`.
* Link goes to the leave page and nothing is fetched: `verify/step3/screenshots/firefox_s2-md-autolink-redirect-to-B_popup.png`.
* DNS rule: `verify/step3/screenshots/chromium_s3-dns-loopback-name.png`.

### Steps 1 and 2 rerun after the step 3 changes

Both were rerun on 2026-11-11 after the new routes were added to `demo/server.py`. Step 1: 14 of 14 checks passed, same as before. Step 2: 132 runs, 120 matched and the same 12 Firefox `css-import` and `css-import-string` runs did not, exactly as in the first step 2 run. The step 1 and step 2 sections above were regenerated by those reruns.
