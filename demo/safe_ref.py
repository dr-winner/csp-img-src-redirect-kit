"""Step 3 reference model: a server side fetcher for images and link previews that
checks EVERY hop. Stdlib only. This is a model written for the test kit, not a product.

Per hop checks, in order:
  1. scheme, host, port and path prefix must match an allowlist entry
  2. no credentials in the URL, no dot segments or encoded dots or backslashes in the path
  3. DNS is resolved here; every resolved address must be public, unless the exact
     host:port is a named test host (the two loopback servers of this kit)
  4. the connection goes to the address that was checked (no second lookup)
  5. at most MAX_HOPS redirects; the Location of every 3xx goes back through 1 to 4
  6. response content type must be on the list, body must match the type's magic bytes,
     and the size cap is enforced from Content-Length and while reading
Every hop is written to the chain, including the one that was refused.
"""
import http.client, ipaddress, os, socket
from urllib.parse import urlsplit, urljoin

MAX_HOPS = 3
TIMEOUT = 4
UA = "RefProxy/1.0 (step3 reference model)"

# Test fixture only: hostnames that resolve to a fixed address inside this kit, so the
# DNS rule can be exercised without any outside network. "cdn-rebind.test" stands in for an
# allowlisted CDN name whose DNS answer points at loopback (a rebinding style trick).
DNS_OVERRIDES = {"cdn-rebind.test": "127.0.0.1", "cdn-internal.test": "10.20.30.40"}

IMAGE_TYPES = {"image/png": [b"\x89PNG\r\n\x1a\n"], "image/gif": [b"GIF87a", b"GIF89a"],
               "image/jpeg": [b"\xff\xd8\xff"], "image/webp": [b"RIFF"]}
IMAGE_MAX = 512 * 1024
PREVIEW_TYPES = {"text/html": None}
PREVIEW_MAX = 64 * 1024

class Policy:
    def __init__(self, name, entries, test_hosts, types, max_bytes):
        self.name, self.entries, self.test_hosts = name, entries, set(test_hosts)
        self.types, self.max_bytes = types, max_bytes

def resolve(host):
    if host in DNS_OVERRIDES: return [DNS_OVERRIDES[host]]
    try: ipaddress.ip_address(host); return [host]
    except ValueError: pass
    return sorted({ai[4][0] for ai in socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)})

def is_public(ip):
    a = ipaddress.ip_address(ip)
    return not (a.is_private or a.is_loopback or a.is_link_local or a.is_reserved or a.is_multicast
                or a.is_unspecified or (a.version == 6 and a.ipv4_mapped is not None))

def check_url(url, pol):
    """Returns (ok, reason, ip, parts)."""
    try: p = urlsplit(url)
    except Exception: return False, "unparseable URL", None, None
    if p.scheme not in ("http", "https"): return False, f"scheme not allowed: {p.scheme or '(none)'}", None, p
    if p.username or p.password or "@" in p.netloc: return False, "credentials in URL", None, p
    host = (p.hostname or "").lower()
    try: port = p.port or (443 if p.scheme == "https" else 80)
    except ValueError: return False, "bad port", None, p
    path = p.path or "/"
    low = path.lower()
    if ".." in path or "%2e" in low or "%2f" in low or "\\" in path or "%5c" in low:
        return False, "suspicious path encoding", None, p
    match = [e for e in pol.entries if e[0] == p.scheme and e[1] == host and e[2] == port and path.startswith(e[3])]
    if not match: return False, f"not on {pol.name} allowlist: {p.scheme}://{host}:{port}{path}", None, p
    try: ips = resolve(host)
    except Exception as e: return False, f"DNS failed: {e}", None, p
    if not ips: return False, "DNS returned nothing", None, p
    for ip in ips:
        if not is_public(ip) and (host, port) not in pol.test_hosts:
            return False, f"resolves to non public address {ip}", ip, p
    return True, "allowed", ips[0], p

def fetch(url, pol, rail=("127.0.0.1",)):
    """Follow up to MAX_HOPS redirects, checking every hop. Returns dict with ok, reason, chain, body, ctype."""
    chain, cur = [], url
    for hop in range(MAX_HOPS + 1):
        ok, why, ip, p = check_url(cur, pol)
        step = {"hop": hop, "url": cur, "resolved": ip, "check": why}
        chain.append(step)
        if not ok:
            step["decision"] = "refused"; return {"ok": False, "reason": why, "chain": chain}
        if ip not in rail:  # kit safety rail, separate from the policy: never leave loopback
            step["decision"] = "refused by loopback safety rail"
            return {"ok": False, "reason": "safety rail", "chain": chain}
        port = p.port or 80
        conn = http.client.HTTPConnection(ip, port, timeout=TIMEOUT)  # connect to the checked address
        target = (p.path or "/") + (("?" + p.query) if p.query else "")
        try:
            conn.request("GET", target, headers={"Host": p.netloc, "User-Agent": UA, "Accept": ",".join(pol.types)})
            r = conn.getresponse()
            step["status"] = r.status
            if r.status in (301, 302, 303, 307, 308):
                loc = r.getheader("Location") or ""
                step["location"] = loc; step["decision"] = "redirect, next hop will be checked"
                r.read(0); conn.close()
                if hop == MAX_HOPS:
                    step["decision"] = "refused: too many redirects"
                    return {"ok": False, "reason": "too many redirects", "chain": chain}
                cur = urljoin(cur, loc); continue
            if r.status != 200:
                step["decision"] = "refused: upstream status"; conn.close()
                return {"ok": False, "reason": f"upstream status {r.status}", "chain": chain}
            ctype = (r.getheader("Content-Type") or "").split(";")[0].strip().lower()
            step["ctype"] = ctype
            if ctype not in pol.types:
                step["decision"] = "refused: content type"; conn.close()
                return {"ok": False, "reason": f"content type not allowed: {ctype or '(none)'}", "chain": chain}
            clen = r.getheader("Content-Length")
            if clen and clen.isdigit() and int(clen) > pol.max_bytes:
                step["decision"] = "refused: Content-Length over cap"; conn.close()
                return {"ok": False, "reason": f"too large: Content-Length {clen} > {pol.max_bytes}", "chain": chain}
            body = r.read(pol.max_bytes + 1); conn.close()
            if len(body) > pol.max_bytes:
                step["decision"] = "refused: body over cap"
                return {"ok": False, "reason": f"too large: body over {pol.max_bytes}", "chain": chain}
            magic = pol.types.get(ctype)
            if magic and not any(body.startswith(m) for m in magic):
                step["decision"] = "refused: body does not match content type"
                return {"ok": False, "reason": "body does not match declared content type", "chain": chain}
            step["decision"] = "served"; step["bytes"] = len(body)
            return {"ok": True, "reason": "served", "chain": chain, "body": body, "ctype": ctype, "final_url": cur}
        except Exception as e:
            step["decision"] = f"error: {e}"; conn.close()
            return {"ok": False, "reason": f"fetch error: {e}", "chain": chain}
    return {"ok": False, "reason": "too many redirects", "chain": chain}
