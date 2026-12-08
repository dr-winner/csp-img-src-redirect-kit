### How to read the CSP variants

Step 2 was set up with three variants: no CSP, `img-src 'self'`, and `img-src 'self'` plus redirect. The third is covered by the redirect targets rather than a separate header: every channel ran under `img-src 'self'` with a direct target on B, a same origin redirect that lands on A, and a same origin redirect that lands on B. The CSP header in step 2 also carries `report-uri /csp-report`, so the reports in the table are the real POST bodies the browsers sent. It does not change what is enforced.

### Findings that hold in both browsers

* **A sanitizer that checks only `img src` leaks through `srcset` and `<picture><source>`.** The guard logged ALLOW for `/assets/ok.svg`, the browser never fetched `ok.svg`, and it fetched the `srcset` target instead. Same for CSS `background-image` in a `style` attribute or a `<style>` block.
* **`img-src 'self'` stops those image and CSS background channels only when the final target is another origin.** A same origin redirect that lands on `/collect` still loaded in every image like channel, with no violation event and no report.
* **The CSP report names the allowed hop, not the real target.** For every blocked redirect to B, both the page event `blockedURI` and the `blocked-uri` in the report POST named `A/assets/redirect-xorigin`, which is on the allowed origin. Neither mentions B. A team reading reports would see their own path.
* **The first hop image proxy leaks and CSP cannot see it.** The browser only requested same origin `/proxy`, so there was no violation and no report. The proxy validated `/assets/redirect-xorigin`, followed the 302, and `/collect` on B was hit by `Python-urllib`. With per hop validation the same three targets produced no `/collect` request at all.
* **The link preview leaks with no click, from the server.** `/preview` fetched every target, including through both redirects, and CSP played no part. Server B logged `Python-urllib` as the client.
* **Markdown links do not fetch until clicked, and the click is not covered by `img-src`.** Before the click both browsers sent nothing for the run. After the click the new tab reached the target, including through redirects, under every CSP variant.
* **`@import` in a `<style>` block ignores `img-src 'self'`.** With raw HTML inserted via `innerHTML`, both browsers fetched the `@import` target on B under `img-src 'self'`, with no violation, because `@import` falls under `style-src`, which this policy does not set.

### The one result that differed from the expectation

The `css-import` and `css-import-string` runs in Firefox fetched nothing, with or without CSP. Chromium fetched in every case. Those are the 12 runs listed above as not matching. They are reported as observed, not changed.

A follow up probe (`verify/step2/probe_firefox_import.py`, output in `probe_firefox_import.txt`) narrowed it down. In this Firefox build, when the page first parses `<style>@import url(X)>` in an inert `DOMParser` document, a later live `@import` of the same URL X makes no network request. A different URL, a `<template>` parse, or editing the style text after import all fetch normally. Both sanitizer renderers here parse with `DOMParser` first, which is why they did not leak in Firefox. This looks like a cache side effect of the earlier parse, not a security control, and it should not be relied on. The `css-import-raw` channel, with no `DOMParser` step, leaked in both browsers.

### Caveats

* Headless Playwright builds of Chromium and Firefox on Linux, not branded desktop browsers. WebKit is still untested because the test host is missing its system libraries.
* The previewer and proxy are small stdlib fetchers written for this kit. They are a model of the first hop versus per hop design, not a test of any real product.
* Every server side fetch also passes a loopback safety rail that refuses any start URL or hop outside 127.0.0.1. That rail is separate from the policies under test and keeps the kit local.
* For `redirect-to-A` the `/collect` hit is on the app's own origin. That counts as a leak in this kit because `/collect` stands in for any endpoint that logs query strings, such as an open redirect target or a logging path on the same host.
