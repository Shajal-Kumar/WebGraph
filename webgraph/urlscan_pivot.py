"""
urlscan_pivot.py — urlscan.io scan + hash-pivot backend
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  1. Search-first: reuse any scan < 24h old before spending a scan credit
  2. Extract SHA256 resource hashes from the scan result
  3. Pivot each hash → every other scanned page that loaded the same resource
  4. Flag "high-confidence" domains that share several hashes with each other

Used by app.py. Needs a urlscan.io API key (URLSCAN_API_KEY).
"""

import csv
import os
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

import requests

# ─────────────────────────────────────────────────────────────────
# CONFIG
# ─────────────────────────────────────────────────────────────────
API_KEY  = os.environ.get("URLSCAN_API_KEY", "YOUR_API_KEY_HERE")
BASE_URL = "https://urlscan.io"

POLL_INTERVAL          = 5      # seconds between result-ready polls
POLL_TIMEOUT           = 120    # max seconds to wait for a scan
HASH_PIVOT_LIMIT       = 10     # max results per hash pivot
RECENT_SCAN_HOURS      = 24     # reuse scans newer than this
HIGH_CONF_THRESHOLD    = 3      # shared hashes for a high-confidence cluster
SLEEP_BETWEEN_SEARCHES = 1.0    # seconds between Search API calls
SLEEP_BETWEEN_DOMAINS  = 15.0   # seconds between CSV domain batches

# Logging
LOG_FILE = "scan_log.csv"       # written alongside output files

# ─────────────────────────────────────────────────────────────────
# HASH ALLOWLIST — hashes of benign, widely shared resources (jQuery,
# Bootstrap, analytics snippets…) that would otherwise connect unrelated
# sites. Add full 64-character SHA256 values you have verified.
# (A frequency-based rarity score to replace this is on the roadmap.)
# ─────────────────────────────────────────────────────────────────
HASH_WHITELIST: set = set()

# ─────────────────────────────────────────────────────────────────
# SCAN LOGGER
# ─────────────────────────────────────────────────────────────────

class ScanLogger:
    """Appends a row to scan_log.csv for every domain processed."""

    def __init__(self, log_path: str):
        self.log_path = Path(log_path)
        self._ensure_header()

    def _ensure_header(self):
        if not self.log_path.exists():
            with open(self.log_path, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow([
                    "timestamp", "domain", "uuid", "scan_age_hours",
                    "reused_scan", "hashes_found", "hashes_after_filter",
                    "related_domains", "hc_clusters", "output_file", "status"
                ])

    def log(self, domain: str, uuid: str, scan_age_hours: float,
            reused: bool, hashes_total: int, hashes_filtered: int,
            related: int, hc: int, output_file: str, status: str):
        with open(self.log_path, "a", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow([
                datetime.now(timezone.utc).isoformat(),
                domain, uuid,
                f"{scan_age_hours:.2f}" if scan_age_hours is not None else "",
                reused, hashes_total, hashes_filtered,
                related, hc, output_file, status
            ])
        print(f"  [📋] Logged → {self.log_path}")


# ─────────────────────────────────────────────────────────────────
# HTTP HELPERS
# ─────────────────────────────────────────────────────────────────

def _headers() -> dict:
    return {"API-Key": API_KEY, "Content-Type": "application/json"}


def api_get(path: str, params: dict = None) -> dict:
    resp = requests.get(f"{BASE_URL}{path}", headers=_headers(),
                        params=params, timeout=20)
    resp.raise_for_status()
    return resp.json()


def api_post(path: str, payload: dict) -> dict:
    resp = requests.post(f"{BASE_URL}{path}", headers=_headers(),
                         json=payload, timeout=20)
    resp.raise_for_status()
    return resp.json()


# ─────────────────────────────────────────────────────────────────
# STEP 1 — SEARCH-FIRST SCAN LOGIC
# ─────────────────────────────────────────────────────────────────

def find_recent_scan(domain: str) -> tuple[str | None, float | None]:
    """
    Search for an existing scan of domain newer than RECENT_SCAN_HOURS.
    Returns (uuid, age_hours) or (None, None).
    """
    print(f"  [🔎] Searching for existing scan: domain:{domain}")
    try:
        data = api_get("/api/v1/search/", {"q": f"domain:{domain}", "size": 10})
        now  = datetime.now(timezone.utc)
        for result in data.get("results", []):
            ts = result.get("task", {}).get("time", "")
            if not ts:
                continue
            scanned_at = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            age_hours  = (now - scanned_at).total_seconds() / 3600
            if age_hours <= RECENT_SCAN_HOURS:
                uuid = result.get("_id", "")
                print(f"  [✓] Reusing existing scan (age {age_hours:.1f}h) → {uuid}")
                return uuid, age_hours
        print(f"  [→] No recent scan found — will submit a new private scan.")
        return None, None
    except Exception as e:
        print(f"  [warn] Search check error: {e}. Falling back to new scan.")
        return None, None
    finally:
        time.sleep(SLEEP_BETWEEN_SEARCHES)


def submit_scan(domain: str) -> str:
    """Submit a private scan, return UUID."""
    url = domain if domain.startswith("http") else f"https://{domain}"
    print(f"  [→] Submitting private scan: {url}")
    data = api_post("/api/v1/scan/", {"url": url, "visibility": "private"})
    uuid = data.get("uuid", "")
    if not uuid:
        raise RuntimeError(f"No UUID returned: {data}")
    print(f"  [✓] Scan submitted → {uuid}")
    return uuid


def poll_result(uuid: str) -> dict:
    """Poll until the scan result is ready."""
    print(f"  [⏳] Polling result for {uuid}…")
    deadline = time.time() + POLL_TIMEOUT
    while time.time() < deadline:
        try:
            data = api_get(f"/api/v1/result/{uuid}/")
            print("  [✓] Result ready.")
            return data
        except requests.HTTPError as e:
            if e.response.status_code == 404:
                time.sleep(POLL_INTERVAL)
            else:
                raise
    raise TimeoutError(f"Scan {uuid} not ready after {POLL_TIMEOUT}s")


def get_scan(domain: str) -> tuple[str, dict, float | None, bool]:
    """
    Search-first entry point.
    Returns (uuid, result_json, age_hours, was_reused).
    """
    uuid, age = find_recent_scan(domain)
    reused = uuid is not None
    if not uuid:
        uuid = submit_scan(domain)
    result = poll_result(uuid)
    return uuid, result, age, reused


# ─────────────────────────────────────────────────────────────────
# STEP 2 — HASH EXTRACTION + WHITELIST FILTER
# ─────────────────────────────────────────────────────────────────

def extract_hashes(result: dict) -> tuple[list[str], int]:
    """
    Pull hashes from result['lists']['hashes'], deduplicate, filter whitelist.
    Returns (suspicious_hashes, total_before_filter).
    """
    raw      = result.get("lists", {}).get("hashes", [])
    unique   = list({h for h in raw if h and isinstance(h, str)})
    filtered = [h for h in unique if h not in HASH_WHITELIST]
    skipped  = len(unique) - len(filtered)
    print(f"  [#] Hashes: {len(unique)} total | {skipped} whitelisted | "
          f"{len(filtered)} suspicious → will pivot")
    return filtered, len(unique)


# ─────────────────────────────────────────────────────────────────
# STEP 3 — HASH PIVOT
# ─────────────────────────────────────────────────────────────────

def pivot_hash(sha256: str) -> list[dict]:
    """Query GET /api/v1/search/?q=hash:{sha256}."""
    try:
        data = api_get("/api/v1/search/",
                       {"q": f"hash:{sha256}", "size": HASH_PIVOT_LIMIT})
        return data.get("results", [])
    except Exception as e:
        print(f"    [warn] Pivot failed for {sha256[:16]}…: {e}")
        return []


def run_pivot(hashes: list[str], origin_domain: str = "") -> tuple[dict, dict]:
    """
    Pivot all hashes. Returns:
      hash_to_domains: { sha256 → [domain, ...] }
      domain_meta:     { domain → {uuid, url, ip, country, title,
                                   shared_hashes, high_confidence} }

    origin_domain is excluded from results so it never appears as a related site.
    """
    hash_to_domains: dict[str, list[str]] = {}
    domain_to_hashes: dict[str, set]      = defaultdict(set)
    domain_meta: dict[str, dict]          = {}

    # Build a set of origin variants to skip (bare, www., ftp. prefixes)
    origin_clean = origin_domain.lower().strip()
    skip_domains = {
        origin_clean,
        f"www.{origin_clean}",
        f"ftp.{origin_clean}",
        origin_clean.removeprefix("www."),
        origin_clean.removeprefix("ftp."),
    } - {""}

    for i, h in enumerate(hashes):
        print(f"  [↪] ({i+1}/{len(hashes)}) hash:{h[:16]}…")
        results = pivot_hash(h)

        for r in results:
            page   = r.get("page", {})
            domain = page.get("domain", "")
            if not domain or domain.lower() in skip_domains:
                continue
            domain_to_hashes[domain].add(h)
            if domain not in domain_meta:
                domain_meta[domain] = {
                    "uuid":    r.get("_id", ""),
                    "url":     page.get("url", ""),
                    "ip":      page.get("ip", ""),
                    "country": page.get("country", ""),
                    "title":   page.get("title", ""),
                    "asn":     page.get("asn", ""),
                    "asnname": page.get("asnname", ""),
                    "server":  page.get("server", ""),
                    # registrar intentionally omitted — populated via RDAP
                    # during evidence capture only, to ensure accuracy
                }

        hash_to_domains[h] = list({
            r.get("page", {}).get("domain", "")
            for r in results
            if r.get("page", {}).get("domain")
            and r.get("page", {}).get("domain", "").lower() not in skip_domains
        })
        time.sleep(SLEEP_BETWEEN_SEARCHES)

    # Mark high-confidence clusters (share 3+ hashes)
    dom_list = list(domain_to_hashes.keys())
    hc_set: set[str] = set()
    for i in range(len(dom_list)):
        for j in range(i + 1, len(dom_list)):
            shared = domain_to_hashes[dom_list[i]] & domain_to_hashes[dom_list[j]]
            if len(shared) >= HIGH_CONF_THRESHOLD:
                hc_set.add(dom_list[i])
                hc_set.add(dom_list[j])

    for d in domain_meta:
        domain_meta[d]["shared_hashes"]   = list(domain_to_hashes[d])
        domain_meta[d]["high_confidence"] = d in hc_set

    hc_count = len(hc_set)
    print(f"\n  [📊] Pivot complete: {len(domain_meta)} unique domains "
          f"({hc_count} in high-confidence clusters)")
    return hash_to_domains, domain_meta


# ─────────────────────────────────────────────────────────────────
# SCREENSHOTS — urlscan.io pre-rendered PNGs (no local rendering needed)
# ─────────────────────────────────────────────────────────────────

def build_screenshot_map(origin_uuid: str, domain_meta: dict) -> dict[str, str]:
    """Return { domain → urlscan screenshot URL }, with "__origin__" for the target."""
    shots = {dom: urlscan_screenshot(meta.get("uuid", ""))
             for dom, meta in domain_meta.items()}
    shots["__origin__"] = urlscan_screenshot(origin_uuid)
    return shots


def urlscan_screenshot(uuid: str) -> str:
    return f"https://urlscan.io/screenshots/{uuid}.png" if uuid else ""

def urlscan_report(uuid: str) -> str:
    return f"https://urlscan.io/result/{uuid}/" if uuid else "#"
