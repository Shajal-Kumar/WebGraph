"""
capture_worker.py — Playwright capture worker
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Launched as a subprocess by evidence_capture.py.
Captures are sequential — simple, stable, no threading.

Per domain:
  1. ipinfo.io  → ASN + ISP (from IP)
  2. RDAP       → Registrar (two-step: IANA bootstrap → rdap.org fallback)
Both injected into the forensic header bar on the screenshot.
"""

import sys
import json
import socket
import urllib.request
from urllib.parse import quote
import tldextract
from pathlib import Path
from datetime import datetime, timezone


# ── Helpers ───────────────────────────────────────────────────────

def country_flag(iso):
    if not iso or len(iso) != 2:
        return "🌐"
    return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in iso.upper())


def resolve_ip(domain):
    try:
        return socket.gethostbyname(domain)
    except Exception:
        return ""


def ip_to_asn(ip: str) -> tuple[str, str]:
    """Query ipinfo.io → (asn, isp). Free, no key needed."""
    if not ip:
        return "", ""
    try:
        req = urllib.request.Request(
            f"https://ipinfo.io/{ip}/json",
            headers={"Accept": "application/json", "User-Agent": "WebGraph-Pivot/1.0"},
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read())
        org = data.get("org", "")  # e.g. "AS13335 Cloudflare, Inc."
        if org and " " in org:
            asn, isp = org.split(" ", 1)
        else:
            asn, isp = org, ""
        return asn, isp
    except Exception:
        return "", ""


# ── RDAP ─────────────────────────────────────────────────────────

def _rdap_fetch(url: str, timeout: int = 12) -> dict:
    """Fetch a URL and parse JSON."""
    req = urllib.request.Request(
        url,
        headers={
            "Accept":     "application/rdap+json, application/json",
            "User-Agent": "WebGraph-Pivot/1.0",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read())


def _extract_email_from_entity(entity: dict) -> str:
    """Extract email from a vcard entity."""
    vcard_array = entity.get("vcardArray")
    if vcard_array and len(vcard_array) > 1:
        for field in vcard_array[1]:
            if isinstance(field, (list, tuple)) and len(field) >= 4:
                if field[0] == "email" and field[-1]:
                    return str(field[-1]).strip()
    return ""


def _extract_abuse_email(data: dict) -> str:
    """
    Extract abuse contact email from RDAP response.

    Search strategy (most authoritative first):
      1. Entity with role "abuse" at any nesting depth
      2. "abuse" in the publicIds type  
      3. Registrar entity email as final fallback

    Some registrars (e.g. Gname) nest the abuse contact inside the
    registrar entity rather than as a top-level entity.
    """
    registrar_email = ""

    def search_entities(entities: list, depth: int = 0) -> str:
        if depth > 4:
            return ""
        for entity in entities:
            if not isinstance(entity, dict):
                continue
            roles = entity.get("roles", [])

            if "abuse" in roles:
                email = _extract_email_from_entity(entity)
                if email:
                    return email

            # Check nested entities for abuse role
            nested_result = search_entities(entity.get("entities", []), depth + 1)
            if nested_result:
                return nested_result

            # Collect registrar email as fallback
            nonlocal registrar_email
            if "registrar" in roles and not registrar_email:
                registrar_email = _extract_email_from_entity(entity)
                # Also check nested entities of registrar for abuse
                for sub in entity.get("entities", []):
                    if isinstance(sub, dict) and "abuse" in sub.get("roles", []):
                        email = _extract_email_from_entity(sub)
                        if email:
                            return email

        return ""

    result = search_entities(data.get("entities", []))
    return result or registrar_email


def _extract_registrar_name(data: dict) -> str:
    """
    Robustly extract registrar name from an RDAP response.

    Handles multiple common structures:
      - vcardArray with fn field (standard)
      - entity["fn"] directly at entity level
      - entity["name"] directly
      - Nested entities (registrar inside another entity)
      - publicIds IANA Registrar ID with name lookup fallback

    Tries all entities at any nesting level that have role "registrar".
    """
    def extract_from_entity(entity: dict) -> str:
        # Try vcardArray first (most common)
        vcard_array = entity.get("vcardArray")
        if vcard_array and len(vcard_array) > 1:
            fields = vcard_array[1]
            if isinstance(fields, list):
                for field in fields:
                    if isinstance(field, (list, tuple)) and len(field) >= 4:
                        if field[0] == "fn" and field[3]:
                            return str(field[3]).strip()
                    # Some servers use index 3 as a list
                    if isinstance(field, (list, tuple)) and len(field) >= 4:
                        if field[0] == "fn":
                            val = field[-1]  # last element
                            if val and isinstance(val, str):
                                return val.strip()

        # Try direct fn/name fields at entity level
        for key in ("fn", "name", "handle"):
            val = entity.get(key, "")
            if val and isinstance(val, str) and len(val) > 2:
                return val.strip()

        return ""

    def search_entities(entities: list, depth: int = 0) -> str:
        """Recursively search entities and nested entities for registrar role."""
        if depth > 3:   # don't recurse forever
            return ""
        for entity in entities:
            if not isinstance(entity, dict):
                continue
            roles = entity.get("roles", [])
            if "registrar" in roles:
                name = extract_from_entity(entity)
                if name:
                    return name
            # Search nested entities
            nested = entity.get("entities", [])
            if nested:
                name = search_entities(nested, depth + 1)
                if name:
                    return name
        return ""

    return search_entities(data.get("entities", []))


# Cache IANA bootstrap once per worker process
_iana_bootstrap: dict = {}

def _get_rdap_server(tld: str) -> str:
    """Find the authoritative RDAP server for a TLD via IANA bootstrap."""
    global _iana_bootstrap
    if not _iana_bootstrap:
        try:
            _iana_bootstrap = _rdap_fetch(
                "https://data.iana.org/rdap/dns.json", timeout=10
            )
        except Exception:
            return ""

    tld_lower = tld.lower().lstrip(".")
    for entry in _iana_bootstrap.get("services", []):
        tlds, servers = entry[0], entry[1]
        if tld_lower in [t.lower() for t in tlds]:
            return servers[0].rstrip("/") if servers else ""
    return ""


def rdap_registrar(domain: str) -> tuple[str, str]:
    """
    Look up registrar name and abuse/contact email for a domain via RDAP.

    Uses tldextract to extract the registered domain (apex domain)
    before querying — handles subdomains and multi-part TLDs correctly.

    Strategy:
      1. rdap.org — follows referrals automatically, most complete.
      2. IANA bootstrap → authoritative TLD server — fallback.

    Returns:
        (registrar_name, abuse_email) — either may be empty string on failure.
    """
    ext = tldextract.extract(domain)
    registered = ext.top_domain_under_public_suffix or domain

    # ── Step 1: rdap.org ─────────────────────────────────────────
    try:
        data  = _rdap_fetch(f"https://rdap.org/domain/{quote(registered, safe='')}")
        reg   = _extract_registrar_name(data)
        email = _extract_abuse_email(data)
        if reg or email:
            return reg, email
    except Exception:
        pass

    # ── Step 2: IANA bootstrap → authoritative server ─────────────
    tld = ext.suffix if ext.suffix else (registered.rsplit(".", 1)[-1] if "." in registered else "")
    if tld:
        try:
            server = _get_rdap_server(tld)
            if server:
                data  = _rdap_fetch(f"{server}/domain/{quote(registered, safe='')}")
                reg   = _extract_registrar_name(data)
                email = _extract_abuse_email(data)
                if reg or email:
                    return reg, email
        except Exception:
            pass

    return "", ""


# ── Forensic bar HTML ─────────────────────────────────────────────

def mock_bar_html(url, ip, timestamp, asn, isp, registrar, flag, country):
    return (
        '<div id="__forensic_bar__" style="'
        'all:initial;position:fixed;top:0;left:0;right:0;'
        'z-index:2147483647;background:#1e2330;'
        'font-family:Segoe UI,Arial,sans-serif;font-size:12px;'
        'color:#e0e4ef;padding:6px 14px;display:flex;'
        'flex-direction:column;gap:3px;'
        'box-shadow:0 2px 8px rgba(0,0,0,.5);'
        'border-bottom:2px solid #d92b2b;">'

        # Row 1 — URL bar
        '<div style="display:flex;align-items:center;gap:8px;background:#2b3044;'
        'border-radius:4px;padding:4px 10px;border:1px solid #3a4060;">'
        '<span style="color:#4ade80;font-size:11px;">&#128274;</span>'
        '<span style="color:#94a3b8;font-size:10px;">URL</span>'
        f'<span style="color:#f1f5f9;font-weight:600;word-break:break-all;">{url}</span>'
        '</div>'

        # Row 2 — metadata chips
        '<div style="display:flex;gap:10px;flex-wrap:wrap;padding:2px 4px;">'

        f'<span style="background:#1e3a5f;border-radius:3px;padding:2px 8px;font-size:10px;">'
        f'<span style="color:#94a3b8;">IP</span> '
        f'<span style="color:#60a5fa;font-weight:600;">{ip or "unresolved"}</span></span>'

        f'<span style="background:#1e3a5f;border-radius:3px;padding:2px 8px;font-size:10px;">'
        f'<span style="color:#94a3b8;">ASN</span> '
        f'<span style="color:#818cf8;font-weight:600;">{asn or "—"}</span></span>'

        f'<span style="background:#1e3a5f;border-radius:3px;padding:2px 8px;font-size:10px;">'
        f'<span style="color:#94a3b8;">ISP</span> '
        f'<span style="color:#a78bfa;font-weight:600;">{isp or "—"}</span></span>'

        f'<span style="background:#1e3a5f;border-radius:3px;padding:2px 8px;font-size:10px;">'
        f'<span style="color:#94a3b8;">Registrar</span> '
        f'<span style="color:#34d399;font-weight:600;">{registrar or "—"}</span></span>'

        f'<span style="background:#1e3a5f;border-radius:3px;padding:2px 8px;font-size:10px;">'
        f'<span style="color:#94a3b8;">Country</span> '
        f'<span style="color:#f9a8d4;font-weight:600;">{flag} {country or "—"}</span></span>'

        f'<span style="background:#3b1a1a;border-radius:3px;padding:2px 8px;'
        f'font-size:10px;margin-left:auto;">'
        f'<span style="color:#94a3b8;">Captured</span> '
        f'<span style="color:#fb923c;font-weight:600;">{timestamp}</span></span>'

        + '</div></div>'
    )


# ── Single capture ────────────────────────────────────────────────

def capture_one(browser, domain, meta, output_dir, timeout_ms):
    url     = meta.get("url", "") or f"https://{domain}"
    ip      = meta.get("ip", "") or resolve_ip(domain)
    country = meta.get("country", "")
    flag    = country_flag(country)

    # ASN + ISP from ipinfo.io
    asn = meta.get("asn", "")
    isp = meta.get("asnname", meta.get("isp", ""))
    if (not asn or not isp) and ip:
        resolved_asn, resolved_isp = ip_to_asn(ip)
        asn = asn or resolved_asn
        isp = isp or resolved_isp

    # Registrar + abuse email — always from RDAP, never from urlscan
    registrar, abuse_email = rdap_registrar(domain)
    print(f"  RDAP {domain}: {registrar!r} / {abuse_email!r}", flush=True)

    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    result = {
        "domain":      domain,
        "url":         url,
        "ip":          ip,
        "asn":         asn,
        "isp":         isp,
        "registrar":   registrar,
        "abuse_email": abuse_email,
        "country":     country,
        "flag":        flag,
        "timestamp":   timestamp,
        "screenshot":  "",
        "error":       "",
    }

    context = None
    page    = None
    try:
        context = browser.new_context(
            viewport={"width": 1440, "height": 900},
            ignore_https_errors=True,
            user_agent=(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/124.0.0.0 Safari/537.36"
            ),
        )
        page = context.new_page()

        page.goto(url, timeout=timeout_ms, wait_until="domcontentloaded")
        page.wait_for_timeout(1500)

        bar = mock_bar_html(url, ip, timestamp, asn, isp, registrar, flag, country)
        page.evaluate("""(html) => {
            const old = document.getElementById('__forensic_bar__');
            if (old) old.remove();
            const wrap = document.createElement('div');
            wrap.innerHTML = html;
            const bar = wrap.firstElementChild;
            document.documentElement.prepend(bar);
            const h = bar.offsetHeight + 10;
            if (document.body) {
                document.body.style.marginTop =
                    (parseInt(document.body.style.marginTop || '0') + h) + 'px';
            }
        }""", bar)

        page.wait_for_timeout(300)

        safe     = domain.replace(".", "_").replace("/", "_").replace(":", "")
        out_path = Path(output_dir) / f"evidence_{safe}.png"
        page.screenshot(path=str(out_path), full_page=False)
        result["screenshot"] = str(out_path)
        print(f"OK {domain}", flush=True)

    except Exception as e:
        result["error"] = str(e)
        print(f"ERR {domain}: {e}", flush=True)

    finally:
        try: page and page.close()
        except: pass
        try: context and context.close()
        except: pass

    return result


# ── Main ──────────────────────────────────────────────────────────

def main():
    input_path, output_path = sys.argv[1], sys.argv[2]
    payload     = json.loads(Path(input_path).read_text(encoding="utf-8"))
    domains     = payload["domains"]
    domain_meta = payload["domain_meta"]
    output_dir  = payload["output_dir"]
    timeout_ms  = payload.get("timeout_ms", 20000)

    Path(output_dir).mkdir(parents=True, exist_ok=True)

    from playwright.sync_api import sync_playwright

    results = {}
    with sync_playwright() as pw:
        browser = pw.chromium.launch(args=[
            "--no-sandbox",
            "--disable-setuid-sandbox",
            "--disable-dev-shm-usage",
            "--disable-gpu",
        ])

        for domain in domains:
            results[domain] = capture_one(
                browser, domain,
                domain_meta.get(domain, {}),
                output_dir, timeout_ms,
            )

        browser.close()

    Path(output_path).write_text(
        json.dumps(results, ensure_ascii=False), encoding="utf-8"
    )
    print(f"DONE {len(results)}", flush=True)


if __name__ == "__main__":
    main()