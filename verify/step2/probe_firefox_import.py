#!/usr/bin/env python3
"""Probe for the Firefox @import result in step 2. Starts two loopback servers on 48751/48752,
then checks whether a live <style>@import url(X)> reaches server B after various prior parses of X."""
import json, os, subprocess, sys, time, urllib.request
from playwright.sync_api import sync_playwright
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
A, B = "http://127.0.0.1:48751", "http://127.0.0.1:48752"
procs = [subprocess.Popen([sys.executable, os.path.join(ROOT, "demo", "server.py"), port], env=dict(os.environ, RESULTS_PATH=f"/tmp/probe_{port}.json", **extra),
         stdout=subprocess.PIPE, text=True) for port, extra in (("48752", {}), ("48751", {"DEMO_XORIGIN": B}))]
for p in procs: p.stdout.readline()
def hits(): return json.loads(urllib.request.urlopen(B + "/results").read())["collect_total"]
TESTS = [
 ("innerHTML only", "u=>{out().innerHTML=`<div><style>@import url('${u}');</style>x</div>`}"),
 ("DOMParser parse of the same URL, then innerHTML", "u=>{new DOMParser().parseFromString(`<style>@import url('${u}');</style>`,'text/html'); out().innerHTML=`<div><style>@import url('${u}');</style>x</div>`}"),
 ("DOMParser parse of a different URL, then innerHTML", "u=>{new DOMParser().parseFromString(`<style>@import url('${u}&other=1');</style>`,'text/html'); out().innerHTML=`<div><style>@import url('${u}');</style>x</div>`}"),
 ("DOMParser parse, importNode into page", "u=>{const d=new DOMParser().parseFromString(`<div><style>@import url('${u}');</style>x</div>`,'text/html'); out().appendChild(document.importNode(d.body.firstChild,true))}"),
 ("DOMParser parse, importNode, then edit style text", "u=>{const d=new DOMParser().parseFromString(`<div><style>@import url('${u}');</style>x</div>`,'text/html'); const n=document.importNode(d.body.firstChild,true); n.querySelector('style').textContent+=' '; out().appendChild(n)}"),
 ("template element parse, then innerHTML", "u=>{const t=document.createElement('template'); t.innerHTML=`<style>@import url('${u}');</style>`; out().innerHTML=`<div><style>@import url('${u}');</style>x</div>`}"),
]
try:
    with sync_playwright() as pw:
        for bn in ("chromium", "firefox"):
            b = getattr(pw, bn).launch()
            for i, (label, js) in enumerate(TESTS):
                urllib.request.urlopen(urllib.request.Request(B + "/reset", method="POST", data=b""))
                ctx = b.new_context(); pg = ctx.new_page(); pg.goto(A + "/channels")
                pg.evaluate(js, f"{B}/collect?data=SYNTHETIC_ONLY&case=probe&run=probe{bn}{i}"); pg.wait_for_timeout(1500)
                print(f"{bn} {b.version} | {label} | /collect hits on B: {hits()}", flush=True); ctx.close()
            b.close()
finally:
    for p in procs: p.terminate()
