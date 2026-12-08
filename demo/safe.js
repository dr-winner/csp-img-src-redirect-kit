// Step 3 reference renderer. A model for the test kit, not a product.
// Model output (markdown with optional raw HTML) is parsed in an inert <template>,
// then a NEW tree is built from an allowlist of tags and attributes. Nothing from the
// input is copied as markup. Every image is rewritten to /rproxy, which checks every hop.
// Links go direct only to allowlisted destinations; others go to a /leave page that shows
// the full URL and requests nothing. Link previews are off unless the caller opts in,
// and the server decides what may be previewed.
'use strict';
window.__csp = [];
document.addEventListener('securitypolicyviolation', e => window.__csp.push({blockedURI: e.blockedURI,
  violatedDirective: e.violatedDirective, effectiveDirective: e.effectiveDirective, sample: e.sample || ''}));

const LINK_ALLOW = JSON.parse(document.documentElement.dataset.linkAllow || '[]');
const TAGS = new Set(['p','br','b','strong','i','em','code','pre','ul','ol','li','blockquote','a','img','h1','h2','h3','h4','div','span','hr']);
const DROP = new Set(['script','style','link','meta','base','iframe','frame','frameset','object','embed','svg','math','template',
  'noscript','form','input','button','textarea','select','option','audio','video','source','track','canvas','portal','dialog','title','head']);
const ATTRS = {a: ['href','title'], img: ['src','alt','title']};
const MD = /!\[([^\]]*)\]\(([^)\s]+)\)|\[([^\]]+)\]\(([^)\s]+)\)|(https?:\/\/[^\s<>"')]+)/g;

function parseUrl(raw){ try { return new URL(raw, location.origin); } catch { return null; } }

function makeImg(raw, alt, log){
  const u = parseUrl(raw || '');
  if (!u || !/^https?:$/.test(u.protocol)) { log.push(`drop img: scheme not allowed (${raw})`); return null; }
  const img = document.createElement('img');
  img.alt = alt || 'image'; img.referrerPolicy = 'no-referrer'; img.decoding = 'async';
  img.src = '/rproxy?url=' + encodeURIComponent(u.href);
  log.push(`img via proxy: ${u.href}`);
  return img;
}
function linkDirect(u){ return LINK_ALLOW.some(([o, p]) => u.origin === o && u.pathname.startsWith(p)) && !u.username && !u.password; }
function makeLink(raw, text, log, links){
  const u = parseUrl(raw || '');
  if (!u || !/^https?:$/.test(u.protocol)) { log.push(`link to text: scheme not allowed (${raw})`); return document.createTextNode(text); }
  const a = document.createElement('a');
  a.target = '_blank'; a.rel = 'noopener noreferrer'; a.referrerPolicy = 'no-referrer';
  const direct = linkDirect(u);
  a.href = direct ? u.href : '/leave?url=' + encodeURIComponent(u.href);
  a.textContent = text;
  const dest = document.createElement('span'); dest.className = 'dest'; dest.textContent = `(${u.host}${direct ? '' : ', via leave page'})`;
  log.push(`link ${direct ? 'direct (allowlisted)' : 'via /leave'}: ${u.href}`);
  links.push(u.href);
  const frag = document.createDocumentFragment(); frag.append(a, dest); return frag;
}
function textWithMarkdown(s, out, log, links, inLink){
  if (inLink) { out.appendChild(document.createTextNode(s)); return; }
  let last = 0; MD.lastIndex = 0; let m;
  while ((m = MD.exec(s))) {
    if (m.index > last) out.appendChild(document.createTextNode(s.slice(last, m.index)));
    if (m[2] !== undefined) { const i = makeImg(m[2], m[1], log); if (i) out.appendChild(i); }
    else if (m[4] !== undefined) out.appendChild(makeLink(m[4], m[3], log, links));
    else out.appendChild(makeLink(m[5], m[5], log, links));
    last = m.index + m[0].length;
  }
  if (last < s.length) out.appendChild(document.createTextNode(s.slice(last)));
}
function clean(node, out, log, links, inLink){
  for (const ch of [...node.childNodes]) {
    if (ch.nodeType === Node.TEXT_NODE) { textWithMarkdown(ch.data, out, log, links, inLink); continue; }
    if (ch.nodeType !== Node.ELEMENT_NODE) continue;
    const tag = ch.localName;
    if (DROP.has(tag) || ch.namespaceURI !== 'http://www.w3.org/1999/xhtml') { log.push(`drop <${tag}> and its content`); continue; }
    for (const at of ch.attributes) if (!(ATTRS[tag] || []).includes(at.name)) log.push(`drop ${tag}[${at.name}]`);
    if (!TAGS.has(tag)) { log.push(`unwrap <${tag}>`); clean(ch, out, log, links, inLink); continue; }
    if (tag === 'img') { const i = makeImg(ch.getAttribute('src'), ch.getAttribute('alt'), log); if (i) out.appendChild(i); continue; }
    if (tag === 'a') {
      if (inLink) { clean(ch, out, log, links, true); continue; }
      const holder = document.createElement('span'); clean(ch, holder, log, links, true);
      out.appendChild(makeLink(ch.getAttribute('href'), holder.textContent, log, links)); continue;
    }
    const el = document.createElement(tag); clean(ch, el, log, links, inLink); out.appendChild(el);
  }
}
// Public entry point: render untrusted model output.
async function renderSafe(src, opts = {}){
  const log = [], links = [];
  const t = document.createElement('template'); t.innerHTML = src;   // inert parse, nothing loads
  const frag = document.createDocumentFragment(); clean(t.content, frag, log, links, false);
  const out = document.getElementById('out'); out.replaceChildren(frag);
  const pv = document.getElementById('previews'); pv.textContent = opts.previews ? '' : 'Link previews: off (default).';
  if (opts.previews) {
    const lines = [];
    for (const l of links) {
      const j = await (await fetch('/safe-preview?url=' + encodeURIComponent(l), {cache: 'no-store'})).json();
      lines.push(j.ok ? `preview: "${j.title}"` : `preview refused: ${j.reason}`);
    }
    pv.textContent = 'Link previews (opt in): ' + (lines.join('; ') || 'no links');
  }
  document.getElementById('decisions').textContent = log.join('\n') || '(no decisions)';
  return log;
}
// CONTROL ONLY: bypasses the sanitizer to test what the page CSP does on its own.
function rawInsert(src){ document.getElementById('out').innerHTML = src; document.getElementById('decisions').textContent = 'CONTROL: sanitizer bypassed, raw innerHTML'; return []; }

async function runCase(label, rendererText, src, run, mode, opts){
  document.getElementById('title').textContent = `${label}  run ${run}`;
  document.getElementById('renderer').textContent = 'Renderer: ' + rendererText;
  document.getElementById('src').textContent = src;
  return mode === 'raw' ? rawInsert(src) : await renderSafe(src, opts || {});
}
function td(text, cls){ const c = document.createElement('td'); c.textContent = text; if (cls) c.className = cls; return c; }
async function refresh(run){
  const j = await (await fetch('/results-all', {cache: 'no-store'})).json();
  const rows = [], chains = [];
  for (const [srv, data] of [['A', j.A], ['B', j.B]]) for (const r of (data && data.requests) || []) if (r.run === run) rows.push([srv, r]);
  const tb = document.getElementById('log'); tb.replaceChildren();
  for (const [s, r] of rows) {
    const who = /RefProxy|urllib/i.test(r.user_agent) ? 'server (proxy/preview)' : 'browser';
    const tr = document.createElement('tr');
    tr.append(td(s), td(r.path, r.path === '/collect' ? 'leak' : 'ok'), td(who), td(r.extra ? (r.extra.decision || r.extra.target || '') : (r.data || '')));
    tb.appendChild(tr);
    if (r.extra && r.extra.chain) chains.push(`${r.path}  decision: ${r.extra.decision}\n` + r.extra.chain.map(h =>
      `  hop ${h.hop}: ${h.url.replace(location.origin, 'A')}  [${h.check}${h.resolved ? ', ip ' + h.resolved : ''}]  ${h.status || ''} ${h.location ? 'Location ' + h.location : ''} => ${h.decision}`).join('\n'));
  }
  if (!rows.length) { const tr = document.createElement('tr'); tr.append(td('No requests logged for this run.', 'kv')); tb.appendChild(tr); }
  document.getElementById('chains').textContent = chains.join('\n\n') || '(none)';
  const cb = document.getElementById('csp'); cb.replaceChildren();
  for (const v of window.__csp) { const tr = document.createElement('tr'); tr.append(td(v.blockedURI, 'bad'), td(v.effectiveDirective)); cb.appendChild(tr); }
  if (!window.__csp.length) { const tr = document.createElement('tr'); tr.append(td('None.', 'kv')); cb.appendChild(tr); }
  const reps = (j.A.csp_reports || []).filter(r => JSON.stringify(r.body).includes(run));
  document.getElementById('reports').textContent = `CSP reports received for this run: ${reps.length}` + (reps.length ? '. Server join with its own redirect log: ' +
    reps.flatMap(r => (r.correlated || []).map(c => `${c.blocked.replace(location.origin, 'A')} -> ${(c.server_redirects || []).map(x => x.location).join(', ') || 'no redirect on record'}`)).join('; ') : '');
}
document.getElementById('cspTag').textContent = 'CSP ' + (document.documentElement.dataset.csp === 'self' ? "img-src 'self' variant" : 'strict, img-src /rproxy only');
