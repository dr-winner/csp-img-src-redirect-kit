# Defender checklist: rendering model output in a chat UI

Built from the renderer test kit in this repo (steps 1 to 3). Every item in the first list was tested in headless Chromium 156 and Firefox 157 (Playwright builds, Linux) against local servers on 127.0.0.1. Case IDs point at `verify/RESULTS.md` and the raw files in `verify/raw` (step 1), `verify/step2/raw` and `verify/step3/raw`. WebKit and Safari were not tested. The renderer and proxy here are reference models, not products.

## Tested in this kit

1. **Never put model output into the page as HTML.** Parse it somewhere inert, then build a new tree from an allowlist of tags. Carry over only `href` on links and `src` and `alt` on images. Backed by: step 1 `unsafe`, step 3 `s1-unsafe`, `ok-formatting`.
2. **Checking `img src` is not enough. Drop `srcset`, `<picture>` and `<source>`.** A src only check leaked through both in step 2. Backed by: step 2 `srcset`, `picture`; step 3 `s2-srcset-*`, `s2-picture-*`.
3. **Drop `style` attributes and `<style>` blocks outright.** CSS backgrounds and `@import` fetch on their own. Don't try to filter CSS. Backed by: step 2 `css-style-attr`, `css-style-tag`, `css-import-raw`; step 3 `s2-css-*`.
4. **Send every image through your proxy, same origin ones too.** An allowed path on your own origin can 302 anywhere, and the browser follows it. Backed by: step 1 `redirect`; step 3 `s1-redirect`, `s2-*-redirect-to-A`.
5. **The proxy must check every redirect hop with the same rules as the first URL, and cap the number of hops.** A proxy that checks only the first URL leaked to the second origin and CSP never saw it. Backed by: step 2 `proxy-firsthop` versus `proxy-perhop`; step 3 `s1-redirect-xorigin`, `s3-allowlisted-host-redirect`.
6. **Resolve DNS in the proxy, refuse private and loopback answers, and connect to the address you checked.** An allowlisted name is not proof of where it points. Backed by: step 3 `s3-dns-loopback-name`, `s3-dns-private-name` (fixture resolver, not live DNS).
7. **Serve only a short list of image types, check the magic bytes, and cap the size while reading.** Leave SVG out. Backed by: step 3 `s3-ctype-html`, `s3-ctype-mismatch`, `s3-size-cap`, `s1-allowed`.
8. **Log the full hop chain at the proxy, including the hop you refused.** That log is where the real destination shows up. Backed by: step 3 `s2-proxy-perhop-redirect-to-B`, `s1-redirect-xorigin`.
9. **Keep link previews off by default. If you turn them on, the server decides, with an allowlist and the same per hop checks.** A naive previewer fetched every target with no click. Backed by: step 2 `unfurl`; step 3 `s2-unfurl-*`, `s3-unfurl-optin-*`, `ok-preview-optin`.
10. **Links: http and https only. Allowlisted destinations open directly, everything else goes to a page that shows the full URL and fetches nothing.** Markdown links leaked on click in step 2 under every CSP. Backed by: step 2 `md-autolink`; step 3 `s2-md-autolink-*`, `ok-link`, `ok-link-other`, `s3-js-and-data`.
11. **Set `style-src` and `default-src`, not just `img-src`, and scope `img-src` to the proxy path instead of `'self'`.** `img-src 'self'` let a same origin redirect through and ignored `@import`. The path scoped policy blocked the same markup at the first URL. Backed by: step 1 `csp-img-self redirect`; step 2 `css-import-raw`; step 3 `ctl-self-srcset-redirect-to-A` (leaks, expected) versus `ctl-strict-srcset-redirect-to-A`, `ctl-strict-style-import`, `ctl-strict-style-attr`.
12. **Don't trust the URL in a CSP report. Join it with your own redirect log.** Reports named the allowed first hop, never the real target. Backed by: step 1 and step 2 report tables; step 3 `ctl-self-srcset-redirect-to-B`.
13. **Check that reports actually arrive from every browser you support.** With `report-to` set, headless Chromium sent nothing and also stopped using `report-uri`. Firefox used `report-to`. Backed by: step 3 `ctl-self-srcset-redirect-to-B-reportto`.
14. **Expect report noise and filter it.** Chromium reported a `style` attribute while parsing into an inert template, though nothing was rendered or fetched. Firefox reported its favicon under a path scoped `img-src`. Backed by: step 3 `s2-css-style-attr-*` (Chromium), `favicon_reports` in the Firefox raw files.
15. **Test in real browsers and judge by server logs, not by what the sanitizer says it did.** In step 2 a Firefox parsing quirk made a leaky renderer look safe. Backed by: step 2 `css-import` and `css-import-string` in Firefox, `verify/step2/probe_firefox_import.py`.

## General advice we did not test here

* Use a maintained sanitizer rather than a hand written one. This kit's sanitizer was not tested against mutation XSS or parser differential tricks.
* HTTPS only for proxy and preview fetches. Everything here ran over plain HTTP on loopback.
* Live DNS rebinding, where the answer changes between lookups, plus IPv6 and IPv4 mapped addresses against real resolvers.
* Sign proxy URLs (an HMAC over the target) so outsiders can't use your proxy as an open fetcher, and rate limit it.
* The proxy log holds the full URL, which may contain the very data an attacker tried to leak. Store and retain it like sensitive data.
* Trusted Types to stop stray `innerHTML` assignments elsewhere in the app.
* WebKit and Safari, branded desktop browsers, and mobile browsers.
* Limit what sensitive context the model can see in the first place. Output handling is the last line, not the only one.
