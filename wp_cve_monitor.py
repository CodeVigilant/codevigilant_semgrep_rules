#!/usr/bin/env python3
"""
WordPress CVE Monitor for CodeVigilant Semgrep Rules

Checks NVD for new WordPress plugin/theme CVEs, analyzes the vulnerability
pattern against existing semgrep rules, and:
- If caught: comments on tracking issue with which rule(s) would detect it
- If NOT caught: generates a new semgrep rule and creates a PR

Runs every 4 hours via Hermes cron.

KEY INSIGHT: We cannot download "vulnerable" code from WordPress.org — only
the latest patched version is available. So we analyze the CVE DESCRIPTION
to extract the vulnerability pattern, then check if our existing rules cover
that pattern type. We only generate new rules for genuinely uncovered patterns.
"""

import csv
import html as html_lib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

# Paths
REPO_DIR = Path("/root/WORK/codevigilant_semgrep_rules")
STATE_FILE = REPO_DIR / ".wp_cve_state.json"
SEMPEG_BIN = "/root/venv/bin/semgrep"
TRACKING_ISSUE = 1
RULES_DIR = REPO_DIR / "php"

# Monitoring windows
LOOKBACK_DAYS = 7          # NVD publication window
PATCHSTACK_MAX_AGE_H = 72  # Patchstack disclosures newer than this count as "new"
EXPLOITDB_LOOKBACK_DAYS = 21
PATCHSTACK_PAGES = 3       # 20 rows/page on https://patchstack.com/database/
MAX_LISTED = 15           # max findings listed per source section
DRY_RUN = os.environ.get("WP_MONITOR_DRY", "") == "1"


def gh_api_json(endpoint: str, json_data: str = None, method: str = "GET") -> dict:
    """Call GitHub API via gh CLI with JSON body."""
    cmd = ["gh", "api", endpoint, "--method", method]
    if json_data:
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            f.write(json_data)
            tmp_path = f.name
        try:
            cmd.extend(["--input", tmp_path])
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        finally:
            os.unlink(tmp_path)
    else:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    if result.returncode != 0:
        print(f"[ERROR] gh api {endpoint}: {result.stderr.strip()}")
        return {}
    return json.loads(result.stdout) if result.stdout.strip() else {}


def load_state() -> dict:
    if STATE_FILE.exists():
        with open(STATE_FILE) as f:
            return json.load(f)
    return {"processed_cves": [], "last_check": None}


def save_state(state: dict):
    state["last_check"] = datetime.now(timezone.utc).isoformat()
    with open(STATE_FILE, "w") as f:
        json.dump(state, f, indent=2)


def parse_state_time(value) -> Optional[datetime]:
    """Parse `last_check` into an aware UTC datetime, tolerating both Z and offset."""
    if not value or not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def http_get_json(url: str, headers: dict = None, timeout: int = 30) -> Optional[dict]:
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception as e:
        print(f"[WARN] HTTP GET {url}: {e}")
        return None


# ─────────────────────────────────────────────
# CVE SOURCE: NVD API (WordPress plugin CVEs)
# ─────────────────────────────────────────────
def fetch_nvd_wordpress_cves() -> list:
    """Search NVD for recent WordPress plugin/theme CVEs.

    NOTE: the query intentionally does NOT use keywordExactMatch on
    "wordpress plugin" — the dominant Wordfence/Patchstack phrasing is
    "The Foo plugin for WordPress is vulnerable to ...", which that phrase
    filter silently dropped (~80% of published WordPress CVEs).
    We query all WordPress mentions in the window and filter on description.
    """
    vulns = []
    end_date = datetime.now(timezone.utc)
    start_date = end_date - timedelta(days=LOOKBACK_DAYS)
    start_index = 0
    per_page = 2000
    total = None
    fetched = 0
    while True:
        query = urllib.parse.urlencode({
            "keywordSearch": "WordPress",
            "pubStartDate": start_date.strftime("%Y-%m-%dT%H:%M:%S.000+00:00"),
            "pubEndDate": end_date.strftime("%Y-%m-%dT%H:%M:%S.000+00:00"),
            "resultsPerPage": per_page,
            "startIndex": start_index,
        })
        url = "https://services.nvd.nist.gov/rest/json/cves/2.0?" + query
        data = http_get_json(url, timeout=60)
        if not data or "vulnerabilities" not in data:
            print("[WARN] NVD fetch failed at startIndex", start_index)
            break
        total = data.get("totalResults", 0)
        batch = data.get("vulnerabilities", [])
        fetched += len(batch)
        for v in batch:
            item = nvd_item_from_record(v.get("cve", {}))
            if item:
                vulns.append(item)
        if fetched >= total or not batch:
            break
        start_index += len(batch)
    print(f"[INFO] NVD API: {len(vulns)} WordPress plugin/theme CVEs found")
    return vulns


def nvd_item_from_record(cve: dict, require_struct: bool = False) -> Optional[dict]:
    """Turn one NVD record into a monitor item, or None when it is out of scope.

    `require_struct` is used by the unfiltered gap sweep, where the only
    trustworthy WordPress signal is the CNA's structured `affected[]` block.
    """
    cve_id = cve.get("id", "")
    desc = ""
    for d in cve.get("descriptions", []):
        if d.get("lang") == "en":
            desc = d.get("value", "")
            break

    plugin_slug = extract_plugin_from_cve_desc(desc)
    struct_slug = extract_plugin_from_affected(cve)
    ref_slug = None if struct_slug else extract_plugin_from_cve_refs(cve)
    if require_struct and not (struct_slug or ref_slug):
        return None
    if not plugin_slug:
        plugin_slug = struct_slug or ref_slug
    vuln_type = classify_cve_type(cve)
    # A structured wordpress.org packageURL/collectionURL is proof of a WP
    # extension even when the CNA prose never says "WordPress" or "plugin".
    wp_ext = is_wp_extension_desc(desc) or struct_slug is not None or ref_slug is not None
    # Visibility for the two silent-drop paths: state/dedup never sees these,
    # so without a WARN the CVE vanishes from every cycle and every comment.
    # Scoped to WP-extension prose so core/non-plugin records stay quiet.
    if wp_ext and not plugin_slug:
        print(f"[WARN] NVD WP CVE with NO plugin slug ({cve_id}): {desc[:100]}")
    if wp_ext and vuln_type == "unknown":
        print(f"[WARN] NVD WP CVE with UNCLASSIFIED type ({cve_id}): {desc[:100]}")
    if not (cve_id and plugin_slug and vuln_type != "unknown" and wp_ext):
        return None
    return {
        "cve_id": cve_id,
        "plugin_slug": plugin_slug,
        "title": desc[:200],
        "vuln_type": vuln_type,
        "vuln_pattern": extract_vuln_pattern(desc, vuln_type),
        "description": desc,
        "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
    }


def fetch_nvd_structured_gap(since: Optional[datetime], cap_days: int = 3) -> list:
    """Unfiltered pubStartDate sweep for the gap, kept only when a WP package is named.

    `keywordSearch=WordPress` does not index `collectionURL` or references, so a
    Patchstack-CNA record whose prose never says "WordPress" is not returned by
    ANY keyword query (CVE-2026-136010/-129005/-124264 on 2026-11-30 were
    invisible to both the broad and the exact query).  The gap since the last run
    is small (a 6 h window is ~220 records), so sweep it raw and filter locally.
    """
    if not since:
        return []
    end_date = datetime.now(timezone.utc)
    start_date = max(since, end_date - timedelta(days=cap_days))
    if (end_date - start_date) < timedelta(minutes=10):
        return []
    out, start_index, fetched, total = [], 0, 0, None
    while True:
        query = urllib.parse.urlencode({
            "pubStartDate": start_date.strftime("%Y-%m-%dT%H:%M:%S.000+00:00"),
            "pubEndDate": end_date.strftime("%Y-%m-%dT%H:%M:%S.000+00:00"),
            "resultsPerPage": 2000,
            "startIndex": start_index,
        })
        data = http_get_json("https://services.nvd.nist.gov/rest/json/cves/2.0?" + query,
                             timeout=120)
        if not data or "vulnerabilities" not in data:
            print("[WARN] NVD gap sweep failed at startIndex", start_index)
            break
        total = data.get("totalResults", 0)
        batch = data.get("vulnerabilities", [])
        fetched += len(batch)
        for v in batch:
            item = nvd_item_from_record(v.get("cve", {}), require_struct=True)
            if item:
                out.append(item)
        if fetched >= total or not batch:
            break
        start_index += len(batch)
    print(f"[INFO] NVD gap sweep {start_date:%Y-%m-%dT%H:%M}Z→{end_date:%H:%M}Z: "
          f"{fetched} records, {len(out)} structured WordPress")
    return out


def fetch_nvd_structured_window(days: int = 7) -> list:
    """Unfiltered sweep of the whole lookback window, kept only for WP packages.

    `keywordSearch=WordPress` indexes the description text only.  A
    Patchstack-CNA record whose prose never says "WordPress"
    ("Unrestricted Upload of File with Dangerous Type vulnerability in
    <vendor> <product> ... This issue affects <product>") is therefore invisible
    to the keyword query even though its `affected[]` block carries
    `collectionURL: https://wordpress.org/plugins`.

    Measured 2026-12-10 on an 8-day window: 8234 raw records, 949 with a WP
    signal, 65 absent from state, 55 of them accepted by every gate — i.e. a
    pure query miss that no keyword widening reaches.  The 4 h gap sweep only
    covers records published since the previous run, so anything older than
    that stays invisible forever.  Sweeping the whole window closes it; the
    `affected[]`/reference requirement keeps the non-WordPress flood out.
    """
    end_date = datetime.now(timezone.utc)
    start_date = end_date - timedelta(days=days)
    out, start_index, fetched, total = [], 0, 0, None
    while True:
        query = urllib.parse.urlencode({
            "pubStartDate": start_date.strftime("%Y-%m-%dT%H:%M:%S.000+00:00"),
            "pubEndDate": end_date.strftime("%Y-%m-%dT%H:%M:%S.000+00:00"),
            "resultsPerPage": 2000,
            "startIndex": start_index,
        })
        data = http_get_json("https://services.nvd.nist.gov/rest/json/cves/2.0?" + query,
                             timeout=180)
        if not data or "vulnerabilities" not in data:
            print("[WARN] NVD structured window sweep failed at startIndex", start_index)
            break
        total = data.get("totalResults", 0)
        batch = data.get("vulnerabilities", [])
        fetched += len(batch)
        for v in batch:
            item = nvd_item_from_record(v.get("cve", {}), require_struct=True)
            if item:
                out.append(item)
        if fetched >= total or not batch:
            break
        start_index += len(batch)
    print(f"[INFO] NVD structured window sweep {days}d: {fetched} records, "
          f"{len(out)} WordPress packages")
    return out


WP_EXT_RE = re.compile(
    r"(?:plugin|theme)\s+(?:for\s+WordPress|for\s+the\s+WordPress)|"
    r"WordPress\s+(?:plugin|theme)|"
    r"WordPress\s+(?:plugin|theme)\s+(?:before|through|up\s+to)|"
    # VulDB-CNA shape: "Joomla / WordPress Extension - <vendor> - <title>".
    # No "plugin"/"theme" token, so the fallback below missed it and the
    # record died with no WARN at all (CVE-2026-136335, AcyMailing, 2026-12-02).
    r"WordPress\s+Extension\b",
    re.IGNORECASE,
)


def is_wp_extension_desc(desc: str) -> bool:
    """True when the CVE description is about a WordPress plugin or theme."""
    if not desc:
        return False
    return bool(WP_EXT_RE.search(desc)) or (
        "wordpress" in desc.lower() and re.search(r"\b(?:plugin|theme)\b", desc, re.I) is not None
    )


def extract_plugin_from_affected(cve: dict) -> Optional[str]:
    """Slug from the CNA's structured `affected[]` fields.

    Patchstack-CNA prose reads "Insertion of Sensitive Information into
    Externally-Accessible File ... vulnerability in Bold Grid weForms weforms
    allows ..." — no "WordPress", no "plugin", no "plugin for WordPress", so both
    the slug extractor and the WordPress-extension gate fail on it.  The record
    itself names the extension:

        "affected": [{"source": "audit@patchstack.com", "affectedData": [{
            "collectionURL": "https://wordpress.org/plugins",
            "packageName": "weforms", ...}]}]

    Proven on 2026-11-30 by CVE-2026-136010 / -129005 / -124264, which
    keywordSearch=WordPress never returned at all (it does not index
    collectionURL/references) and which the prose gates would have dropped anyway.
    """
    for aff in cve.get("affected") or []:
        for ad in aff.get("affectedData") or []:
            blob = " ".join(str(ad.get(k, "")) for k in
                            ("collectionURL", "repo", "packageURL", "packageName"))
            if not WP_STRUCT_RE.search(blob):
                continue
            name = str(ad.get("packageName") or "").strip()
            if not name:
                m = (WP_SLUG_PATH_RE.search(str(ad.get("collectionURL") or ""))
                     or WP_SLUG_PATH_RE.search(str(ad.get("repo") or ""))
                     or WP_SLUG_PKG_RE.search(str(ad.get("packageURL") or "")))
                name = next((g for g in m.groups() if g), "") if m else ""
            name = name.strip("/ ").lower()
            if name and re.fullmatch(r"[a-z0-9][a-z0-9._-]*", name):
                return name
    return None


WP_STRUCT_RE = re.compile(
    r"(?:wordpress\.org/(?:plugins|themes)|plugins\.svn\.wordpress\.org|"
    r"pkg:wordpress-(?:plugin|theme)/)", re.IGNORECASE)
WP_SLUG_PATH_RE = re.compile(
    r"wordpress\.org/(?:plugins|themes)/([A-Za-z0-9._-]+)|"
    r"plugins\.svn\.wordpress\.org/([A-Za-z0-9._-]+)", re.IGNORECASE)
WP_SLUG_PKG_RE = re.compile(r"pkg:wordpress-(?:plugin|theme)/([A-Za-z0-9._-]+)",
                            re.IGNORECASE)
# Premium marketplaces (CodeCanyon/ThemeForest) are the dominant case: the CNA's
# `affected[].collectionURL` is codecanyon.net, so `extract_plugin_from_affected`
# refuses the record, while the only WordPress signal is the Patchstack
# reference URL.  Seen 2026-12-05 on booknetic (XSS + SQLi, <= 6.2.0).
WP_REF_SLUG_RE = re.compile(
    r"patchstack\.com/database/wordpress/(?:plugin|theme)/([a-z0-9][a-z0-9._-]+)/|"
    r"wpscan\.com/(?:plugin|theme)/([a-z0-9][a-z0-9._-]+)", re.IGNORECASE)


def extract_plugin_from_cve_refs(cve: dict) -> Optional[str]:
    """Slug from a WordPress-specific advisory reference URL.

    Catches records whose prose never says "WordPress"/"plugin" and whose
    `affected[]` block names a non-wordpress.org marketplace (CodeCanyon,
    ThemeForest), which `extract_plugin_from_affected` deliberately rejects.
    """
    for ref in cve.get("references") or []:
        url = str(ref.get("url") or "")
        hit = WP_REF_SLUG_RE.search(url)
        if hit:
            slug = next((g for g in hit.groups() if g), "").lower()
            if slug and slug not in {"wordpress", "plugin", "theme"}:
                return slug
    return None



def extract_plugin_from_cve_desc(desc: str) -> Optional[str]:
    """Extract WordPress plugin slug from CVE description."""
    patterns = [
        # Dominant Wordfence/WPScan phrasing:
        # "The Foo Bar plugin for WordPress is vulnerable to ..."
        # The optional parenthetical covers branded product names such as
        # "The WP Express Checkout (Fast Payments via PayPal & Stripe) plugin
        # for WordPress ..." — the parens used to break every capture and the
        # CVE was then dropped with no WARN (CVE-2026-118699, 2026-12-01).
        r'\bThe\s+([A-Za-z0-9][A-Za-z0-9 \-\_&\.\,\+\u2013\u2014<>=/]{1,90}?)\s*(?:\([^)]{0,70}\)\s*)?(?:plugin|theme)\s+for\s+WordPress',
        # "The Foo Bar <= 1.2.3 plugin ..." / "The Foo plugin (versions ...)"
        r'\bThe\s+([A-Za-z0-9][A-Za-z0-9 \-\_&\.\,\+\u2013\u2014<>=/]{1,90}?)\s+(?:plugin|theme)\b',
        # "WordPress plugin "Foo" before 1.2"
        r'WordPress\s+plugin\s+[\"\'\u201c]([A-Za-z0-9 \-\_\.]{2,60})[\"\'\u201d]',
        # Multi-word names: "The Ultimate Member WordPress plugin before 2.12.1"
        r'(?:The\s+)?([A-Z][A-Za-z0-9]+(?:\s+[A-Za-z0-9]+){1,4})\s+WordPress\s+plugin\s+(?:before|through|up to|prior)',
        # "vulnerability in the Foo plugin" / "in Foo before 1.2"
        r'\bin\s+the\s+([A-Za-z0-9][A-Za-z0-9 \-\_&\.\,\+\u2013\u2014<>=]{1,70}?)\s+plugin\b',
    ]
    false_positives = {
        'before', 'through', 'to', 'the', 'and', 'or', 'in', 'on',
        'for', 'with', 'from', 'that', 'this', 'has', 'was', 'are',
        'not', 'may', 'can', 'could', 'would', 'should', 'will',
        'wordpress', 'plugin', 'theme', 'vulnerability', 'vulnerabilities',
        'allowing', 'allow', 'remote', 'local', 'file', 'code', 'attack',
        # junk captured by loose patterns
        'versions', 'version', 'files', 'file', 'approve', 'up', 'includes',
        'including', 'order', 'orders', 'is', 'it', 'its', 'their', 'a', 'an',
        'following', 'certain', 'some', 'these', 'those', 'which', 'when',
        'authenticated', 'unauthenticated', 'subscriber', 'contributor',
    }
    for pattern in patterns:
        match = re.search(pattern, desc, re.IGNORECASE)
        if match:
            slug = match.group(1).lower().strip()
            # Drop a trailing version only when it actually looks like one (has a dot)
            slug = re.sub(r'\s*(?:<=\s*)?v?\d+(?:\.\d+)+\S*$', '', slug).strip(' .-\u2013\u2014&')
            # Cut marketing taglines: 'Nelio Content - Editorial Calendar' -> 'nelio-content'
            # ... but keep the full name when the head is a bare brand token such as
            # "WC" ("The WC – APG NIF/CIF/NIE Field plugin"), which otherwise collapses
            # the slug to two characters and drops the CVE (CVE-2026-140027).
            slug_parts = re.split(r'\s+[\u2013\u2014]\s+|\s+-\s+|\s*&\s*', slug)
            if len(slug_parts[0].strip()) >= 3:
                slug = slug_parts[0].strip()
            # Normalize multi-word names to kebab-case (e.g. "Ultimate Member" -> "ultimate-member")
            slug = re.sub(r'\s+', '-', slug)
            slug = slug.replace('/', '-')
            slug = re.sub(r'[^a-z0-9._-]+', '-', slug)
            slug = re.sub(r'-{2,}', '-', slug).strip('-')
            # Drop a captured leading article ("The GiveWP" -> "givewp")
            if slug.startswith('the-') and len(slug) > 5:
                slug = slug[4:]
            # Drop a trailing "wordpress" captured inside a multi-word name
            slug = re.sub(r'(-wordpress|-plugin)$', '', slug)
            if slug in false_positives or len(slug) < 3:
                continue
            if re.fullmatch(r'[\d\.\-]+', slug):
                continue
            return slug
    # Last-resort pass: WPScan phrasings ("WPC Linked Variation plugin for
    # WordPress before 4.6.1 contains ...", no leading "The") and long
    # CNA taglines ("The Optimole – Optimize Images | Convert WebP ... plugin
    # for WordPress") matched no pattern above and were dropped with no WARN
    # — 30 of 204 records in one 7-day window.  Permissive by design: a rough
    # slug is only a reporting/lookup key (identity is the CVE id), while None
    # meant the CVE never reached state, coverage check or any comment.
    loose = re.search(
        r'(?:^|\bThe\s+)([A-Z0-9][^\n]{2,170}?)\s*(?:plugin|theme)\s+for\s+WordPress',
        desc, re.IGNORECASE)
    if not loose:
        loose = re.search(r'(?:^|\bThe\s+)([A-Z0-9][^\n]{2,170}?)\s+WordPress\s+(?:plugin|theme)',
                          desc, re.IGNORECASE)
    if not loose:
        loose = (re.search(r'\bin\s+(?:the\s+)?([A-Z0-9][^.\n]{2,110}?)\s+plugin\s+(?:before|through|up\s+to)',
                           desc, re.IGNORECASE)
                 or re.search(r'\bThe\s+([A-Z0-9][^.\n]{2,110}?)\s+plugin\s+(?:before|through|up\s+to)',
                              desc, re.IGNORECASE)
                 or re.search(r'^([A-Z0-9][^.\n]{2,110}?)\s+plugin\s+(?:before|through|up\s+to)',
                              desc, re.IGNORECASE))
    if loose:
        cand = loose.group(1).lower()
        cand = re.sub(r'\([^)]{0,70}\)', ' ', cand)          # drop "(Product Addons)"
        cand = re.sub(r'[\u2122\u00ae\u2019\u2018\']', '', cand)  # (tm)/(r)/typographic quotes
        cand = re.split(r'\s+[\u2013\u2014]\s+|\s*\|\s*|\s+-\s+|:|&|/|\bfor\b|\bby\b', cand)[0]
        cand = re.sub(r'\s+', '-', cand.strip(' .,-')).strip('-')
        cand = re.sub(r'^the-', '', cand)
        cand = re.sub(r'-+', '-', cand)
        if (len(cand) >= 3 and cand not in false_positives
                and not re.fullmatch(r'[\d\.\-]+', cand)
                and 'vulnerab' not in cand and 'wordpress' != cand):
            return cand
    return None


CWE_TYPE_MAP = {
    "CWE-79": "xss",
    "CWE-89": "sql_injection",
    "CWE-22": "lfi",
    "CWE-98": "lfi",
    "CWE-918": "ssrf",
    "CWE-502": "deserialization",
    "CWE-78": "rce",
    "CWE-94": "rce",
    "CWE-434": "rce",
    "CWE-352": "csrf",
    "CWE-284": "idor",
    "CWE-639": "idor",
    "CWE-862": "idor",
    "CWE-863": "idor",
    "CWE-269": "privilege_escalation",
    "CWE-287": "auth_bypass",
    "CWE-306": "auth_bypass",
    "CWE-200": "information_disclosure",
    "CWE-538": "data_exposure",
    # Predictable/attacker-chosen IV in CBC token decryption (Rencontre
    # CVE-2026-118236 reads the IV and the ciphertext out of $_GET).  Its own
    # class because privilege_escalation's keyword list claims every
    # "authentication bypass" advisory and no rule family could see the shape;
    # see the category_mapping note below.
    "CWE-329": "auth_token_forgery",
    # CWE-601 was previously excluded as "not pattern-detectable", but the repo
    # now ships a taint rule for it (coding-standards/security/safe-redirect.yaml
    # -> redirect.unsafe_wp_redirect), so an open-redirect CVE is both
    # classifiable and coverage-checkable.  Wordfence's "does not validate a
    # user-supplied URL before redirecting to it" prose carried NO CWE at all
    # (CVE-2026-137773), so the keyword list must catch it too.
    "CWE-601": "open_redirect",
}


INCLUSION_PROSE_RE = re.compile(
    r"(local file inclusion|remote file inclusion|file inclusion|"
    r"include and execute|include a file|includes? a file)"
)


def classify_cve_type(cve: dict) -> str:
    """Classify vulnerability type from CVE data."""
    desc_text = " ".join(
        d.get("value", "")
        for d in cve.get("descriptions", [])
        if d.get("lang") == "en"
    ).lower()

    # Head-phrase overrides, evaluated before the keyword loop.  The clause right
    # after "vulnerable to" names the root cause; everything later explains
    # impact.  Pure keyword order cannot tell them apart, and it typed the
    # RepairBuddy arbitrary-file-deletion CVE (140258) as `rce` ("… which can
    # easily lead to remote code execution when the right file is deleted") with
    # a false `strong` from rce.eval/exec — a family that cannot delete a file.
    # Delete-side coverage is open PR #214.
    head = desc_text[:220]
    if re.search(r"vulnerable to (?:an? )?(?:arbitrary |unauthenticated )?(?:file|directory) (?:deletion|delete)", head):
        return "file_deletion"
    # CWE-434 (Unrestricted Upload of File with Dangerous Type) is its own sink
    # class.  Upload prose ends in "… allowing the execution of any PHP code",
    # which matched the rce keywords and reported CAUGHT (elessi 133966,
    # save-as-pdf 144060 — 2 cycles running before this).  The CWE is
    # authoritative here, so it is consulted before keywords rather than in the
    # fallback loop.  php/ has no upload rule (open PR #201) => no_mapping.
    # Require an upload signal as well: CNAs also tag CWE-434 on write-to-cache
    # + include RCE (LocateAndFilter 116625), which the rce keywords type
    # correctly and which must not be demoted to the upload class.
    if (re.search(r"\bupload|\$_files|move_uploaded_file|file type|file extension", desc_text)
            and any("CWE-434" == (d.get("value") or "").upper()
                    for w in cve.get("weaknesses") or []
                    for d in w.get("description") or [])):
        return "file_upload"
    # "vulnerable to PHP Object Injection … via deserialization of untrusted
    # input" is a deserialization sink, but the impact clause ("… may allow
    # remote code execution depending on the chain") matched the rce keywords
    # first and credited rce.eval/exec — JetAppointment 144346, where the real
    # sink is maybe_unserialize() and the merged rule
    # `…insecure_deserialization.getpost.unserialize.direct` does apply.
    if re.search(r"vulnerable to (?:php )?object injection", head):
        return "deserialization"

    type_keywords = {
        "sql_injection": ["sql injection", "sqli", "blind sql"],
        "xss": ["cross-site scripting", "xss", "reflected xss", "stored xss",
                "does not sanitise", "does not sanitize", "does not escape",
                # Plural-subject WPScan prose ("WPForms Pro …, WPForms  …
                # do not escape the location URLs … allowing users with the
                # Author role to inject arbitrary HTML") matched nothing and
                # dropped CVE-2026-121846 at the UNCLASSIFIED gate on every 7d
                # window.  Same sink as the singular form.
                "do not sanitise", "do not sanitize", "do not escape",
                "store javascript", "javascript that runs", "unfiltered_html"],
        "rce": ["remote code execution", "rce", "command injection", "code injection"],
        "ssrf": ["server-side request forgery", "ssrf"],
        # Arbitrary file read/download (CWE-22/73) is the read side of the
        # traversal family; the lfi.* rules only match include/require, so
        # file_get_contents()/readfile()/Imagick file-read sinks get their own
        # class — same split classify_text_type already makes for Patchstack
        # titles.  Must precede lfi: Wordfence reads "Directory Traversal ...
        # read the contents of arbitrary files" (CVE-2026-125057 Material
        # Dashboard, CVE-2026-130009 QRcdr) and the traversal keyword used to
        # file those under lfi, whose include rules cannot match a read sink —
        # a false "CAUGHT (strong, 3 rules)".  Must also precede data_exposure:
        # these descriptions say "sensitive information", which otherwise wins
        # (CVE-2026-132598).  `_classify_read_vs_include` restores lfi when the
        # prose is genuinely inclusion-based.
        "file_read": ["arbitrary file read", "file read", "arbitrary file download",
                      "file download", "arbitrary file disclosure",
                      "read the contents of arbitrary files", "read arbitrary files",
                      "read files outside"],
        "lfi": ["local file inclusion", "path traversal", "directory traversal",
                # Wordfence (and AAM 7.0.11, CVE-2026-3420) writes "Local PHP
                # File Inclusion"; the inserted "PHP" defeated every branch and
                # the item fell through to idor via "bypass access controls".
                # Still an include/require sink, so the lfi.* family applies.
                "php file inclusion"],
        # Wordfence/WPScan open-redirect prose; CWE-601 is often absent, and
        # "does not validate a user-supplied URL before redirecting to it"
        # matched nothing, so these CVEs were dropped as UNCLASSIFIED.
        "open_redirect": ["open redirect", "open redirection",
                          "redirect visitors to", "redirecting to it",
                          "redirect to an arbitrary", "unvalidated redirect",
                          "arbitrary url to redirect"],
        # CWE-502 advisories routinely name "arbitrary file deletion" as a
        # POP-chain impact (CVE-2026-148666 ninja-forms), so the deserializer
        # keyword must be tested before file_deletion — otherwise the item is
        # filed under a class whose rule (PR #214) cannot possibly match it.
        "deserialization": ["deserializ", "unserialize"],
        "file_deletion": ["arbitrary file deletion", "arbitrary file delete",
                          "file deletion", "deletes arbitrary files",
                          "before deleting it", "delete image"],
        "rfi": ["remote file inclusion"],
        # CWE-400/CWE-770 DoS ("Allocation of Resources Without Limits or
        # Throttling", "denial of service").  Without these keywords a DoS
        # advisory classified as "unknown" and was DROPPED by the
        # `vuln_type != unknown` gate on the NVD channel (CVE-2026-148762
        # booking-activities) while its Patchstack twin surfaced as no_mapping
        # — i.e. the same vulnerability was invisible on one channel and
        # unlabelled on the other.  dos stays deliberately unmapped in
        # category_mapping: the dos.* rules only match concrete perf smells
        # (ORDER BY RAND, nopaging, huge posts_per_page), never "missing rate
        # limiting", so claiming partial coverage from that family would be a
        # false CAUGHT.  Classified + no_mapping is the honest verdict.
        "dos": ["denial of service", "denial-of-service",
                "allocation of resources without limits",
                "uncontrolled resource consumption", "resource consumption",
                "without limits or throttling", "no rate limiting",
                "missing rate limiting", "unbounded"],
        # Forgeable-signature auth bypass (CWE-287/807/345): the plugin
        # validates a MAC/hook signature against an empty or request-supplied
        # key.  Must precede idor ("does not verify ...") and auth_bypass
        # (whose only merged rules are current_user_can/hardcoded_capability,
        # i.e. CWE-862 checks that cannot see signature maths).  These CVEs
        # used to classify as "unknown" and be dropped pre-analysis:
        # CVE-2026-145501 paytr-sanal-pos, CVE-2026-123120 gitland gateway,
        # CVE-2026-137784 newsletter (all "empty/absent signing key").
        # No merged rule covers this shape -- open PR #256 (HMAC verification
        # key taken from request data) does -- so the class is deliberately
        # unmapped and reports no_mapping (MISSED) instead of a false CAUGHT.
        "signature_forgery": ["keyed cryptographic mac", "signing key",
                              "signature computed", "does not authenticate",
                              "does not validate the signature",
                              "does not verify the signature",
                              "without verifying the signature",
                              "notification signature", "compute a valid",
                              "forged signature", "forge a valid",
                              "forgeable signature", "hmac"],
        # Bare "nonce" used to be a keyword here, which dragged every
        # "missing authorization / does not check a nonce before deleting"
        # advisory into csrf and credited the three nonce rules — 14 of 22 csrf
        # records in the 7d window on 2026-12-11, including the OTP-auth-bypass
        # CVE-2026-119082 (otpa_nonce appears in its prose).  CSRF is the
        # *cross-site* request shape; a genuine nonce-only advisory carries
        # CWE-352, which the fallback map resolves to csrf after the real
        # keywords miss.
        "csrf": ["cross-site request forgery", "csrf", "nonce check", "nonce checks",
                 "capability or nonce", "nonce verification", "verify the nonce",
                 "nonce is not verified"],
        # Forgeable-token auth bypass where the crypto call itself is the flaw:
        # AES-CBC with an IV that arrives in the request (CVE-2026-118236
        # Rencontre, "Authentication Bypass via CBC Bitflipping", decrypts
        # base64_decode($_GET['rencoo']) with base64_decode($_GET['rencii']) and
        # calls wp_set_auth_cookie()).  Must precede privilege_escalation, whose
        # list contains "authentication bypass" and swallowed this advisory, and
        # auth_bypass, whose only matches are the current_user_can /
        # hardcoded_capability lints.  Mapping points at open PR #276
        # (php/wordpress/auth/token_iv_from_request), so until it merges the
        # verdict is no_mapping (MISSED) — the honest reading, not a drop.
        "auth_token_forgery": ["cbc bitflipping", "cbc bit-flipping",
                               "initialization vector", "iv bytes",
                               "aes-256-cbc", "openssl_decrypt",
                               "unauthenticated encryption",
                               "without a message authentication code",
                               "no message authentication code"],
        "privilege_escalation": ["privilege escalation", "authentication bypass",
                                 "privilege", "capability check", "missing authorization",
                                 "missing authentication", "capabilit", "elevat",
                                 "administrator-level"],
        "idor": ["broken access control", "does not verify that", "does not restrict access",
                 "does not properly restrict", "does not verify", "does not restrict",
                 "belongs to the requesting user", "authorized to modify",
                 "access control", "does not check that",
                 # Plural subject again ("WPForms Pro …, WPForms … do not check
                 # that a post submitted to a dynamic choices field is visible")
                 # — CVE-2026-121845 dropped UNCLASSIFIED; class is CWE-639
                 # hidden-post access, so idor (no_mapping) is the honest slot.
                 "do not check that",
                 # CWE-862/639 phrasings: "vulnerable to authorization bypass ...
                 # not properly verifying that a user is authorized" used to
                 # classify as unknown and drop the CVE (CVE-2026-133936).
                 "authorization bypass", "not properly verif",
                 "authorisation check", "authorization check",
                 "does not perform authorisation", "does not perform authorization"],
        # Patchstack CNA + NVD phrasing for CWE-538/CWE-215: "Insertion of Sensitive
        # Information into Externally-Accessible File or Directory ... allows Retrieve
        # Embedded Sensitive Data".  None of the information_disclosure keywords below
        # match it, so these CVEs used to classify as "unknown" and get dropped by the
        # `vuln_type != unknown` gate even when the slug was known.
        #
        # Must precede information_disclosure: a file/export left where anyone can
        # fetch it (UsersWP predictable temp export CVE-2026-141420, PayTR public
        # callback error log CVE-2026-145502) used to classify as
        # information_disclosure and inherit a false "CAUGHT (strong, 7 rules)" from
        # the info_disclosure.* debug-dump rules (print_r/var_dump/phpinfo), which
        # cannot match a web-reachable file at all.  data_exposure is deliberately
        # unmapped, so these now report no_mapping (MISSED) instead.
        "data_exposure": ["sensitive information", "embedded sensitive data",
                          "sensitive data exposure", "debugging code",
                          "publicly accessible", "predictable filename",
                          "predictable location", "publicly accessible location",
                          "backup archives", "export files",
                          "without access protection", "does not protect",
                          # WooCommerce deferred-email job retaining the plaintext
                          # password (CVE-2026-103328): no CWE, no earlier keyword,
                          # so it dropped as UNCLASSIFIED.  It has no matching rule
                          # family yet (open PR #269, CWE-256), and no_mapping is
                          # the honest verdict rather than a silent drop.
                          "plaintext password", "plain text password",
                          "unencrypted password", "password stored in plaintext"],
        "information_disclosure": ["information disclosure"],
        "auth_bypass": ["one-time password", "otp", "does not validate the submitted",
                        "stored secret", "authentication bypass"],
    }
    for vuln_type, keywords in type_keywords.items():
        for kw in keywords:
            # Short tokens ("rce", "otp", "xss") must match whole words — plain
            # substring matching classified "source" as RCE ("...rce").
            if len(kw) <= 6 and re.fullmatch(r"[a-z0-9_-]+", kw):
                hit = re.search(rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])", desc_text)
            else:
                hit = kw in desc_text
            if not hit:
                continue
            # A read keyword must not steal a real file-inclusion advisory:
            # "Local File Inclusion ... read arbitrary files" is still lfi,
            # because the sink the CVE describes is include/require.
            if vuln_type == "file_read" and INCLUSION_PROSE_RE.search(desc_text):
                return "lfi"
            return vuln_type
    # CWE fallback, consulted ONLY when no keyword matched.  The CNA's
    # weaknesses[] carried a usable CWE for most sampled drops, so a CVE whose
    # prose says "authorisation checks" / "does not validate URLs before
    # fetching" stops vanishing at the `vuln_type != unknown` gate.  Business
    # logic CWEs (57, 345, 601) are deliberately absent: those are not
    # pattern-detectable and a forced mapping would be a false positive.
    for w in cve.get("weaknesses", []):
        for d in w.get("description", []):
            mapped = CWE_TYPE_MAP.get((d.get("value") or "").upper())
            if mapped:
                return mapped
    return "unknown"


def extract_vuln_pattern(desc: str, vuln_type: str) -> str:
    """Extract the specific vulnerable code pattern from CVE description."""
    desc_lower = desc.lower()

    patterns = {
        "sql_injection": [
            (r'(?:(?:prepare|query|execute)\s*\(|wpdb)', "wpdb query without proper preparation"),
            (r'(?:\$_GET|\$_POST|\$_REQUEST|\$_COOKIE).*(?:query|sql|prepare)', "user input in SQL query"),
            (r'(?:UNION|SELECT|INSERT|UPDATE|DELETE)\s+(?:ALL\s+)?SELECT', "UNION-based SQL injection"),
        ],
        "xss": [
            (r'(?:echo|print|printf|vprintf)\s+.*\$_(?:GET|POST|REQUEST|COOKIE)', "unescaped output of user input"),
            (r'(?:innerHTML|document\.write|eval\s*\()', "dangerous JavaScript sink"),
            (r'(?:esc_html|esc_attr|esc_url|wp_kses).*\$_(?:GET|POST|REQUEST)', "insufficient escaping"),
            (r'(?:admin_page|admin_notices|settings_page).*\$_', "reflected input in admin page"),
        ],
        "rce": [
            (r'(?:eval|exec|system|passthru|shell_exec|popen|proc_open)\s*\(', "dangerous function call"),
            (r'(?:file_get_contents|file_put_contents|fopen|fwrite)\s*\(.*\$_', "file operation with user input"),
            (r'(?:call_user_func|array_map|array_filter)\s*\(.*\$_', "callback with user input"),
            (r'(?:unserialize|wp_unserialize)\s*\(.*\$_', "deserialization of user input"),
        ],
        "ssrf": [
            (r'(?:file_get_contents|fopen|curl_setopt|wp_remote_get|wp_remote_post)\s*\(.*\$_', "HTTP request with user-controlled URL"),
            (r'(?:get_headers|getimagesize)\s*\(.*\$_', "network function with user input"),
        ],
        "lfi": [
            (r'(?:include|require|include_once|require_once)\s*\(.*\$_', "file inclusion with user input"),
            (r'(?:file_get_contents|fopen|readfile)\s*\(.*\$_', "file read with user input"),
            (r'(?:path|directory|folder).*\.\.\/', "path traversal"),
        ],
        "csrf": [
            (r'(?:wp_ajax|admin_post|admin_init).*\$_(?:POST|GET)', "AJAX handler without nonce check"),
            (r'(?:\$_POST|\$_GET).*(?:create|update|delete|remove)', "state-changing operation without nonce"),
        ],
        "privilege_escalation": [
            (r'(?:current_user_can|user_can|is_super_admin).*\$_', "capability check with user input"),
            (r'(?:update_option|add_option|delete_option)\s*\(.*\$_', "option modification without proper check"),
            (r'(?:wp_insert_user|wp_update_user|wp_delete_user)\s*\(.*\$_', "user manipulation without capability check"),
        ],
        "deserialization": [
            (r'(?:unserialize)\s*\(.*\$_', "deserialization of user input"),
            (r'(?:maybe_unserialize)\s*\(.*\$_', "WordPress unserialization of user input"),
        ],
        "idor": [
            (r'(?:does not (?:verify|check|restrict|properly restrict))', "missing ownership/authorization verification"),
            (r'(?:belongs to the requesting user|authorized to modify)', "missing object-level authorization"),
        ],
        "information_disclosure": [
            (r'(?:publicly accessible|predictable filename|predictable location)', "sensitive files in predictable/public location"),
            (r'(?:backup archives|export files)', "sensitive backup/export file exposure"),
        ],
        "auth_bypass": [
            (r'(?:one-time password|stored secret|otp)', "weak/incorrect OTP verification"),
            (r'(?:does not validate)', "missing credential validation"),
        ],
        "open_redirect": [
            (r'(?:wp_redirect|wp_safe_redirect)\s*\(', "unvalidated redirect target"),
            (r'(?:redirect(?:ing)? (?:to|visitors)|redirect to an arbitrary)',
             "unvalidated redirect destination"),
        ],
    }

    type_patterns = patterns.get(vuln_type, [])
    for regex, pattern_desc in type_patterns:
        if re.search(regex, desc_lower):
            return pattern_desc

    return f"generic {vuln_type} pattern"


# ─────────────────────────────────────────────
# SOURCE 2: Patchstack vulnerability database (disclosures, incl. non-CVE)
# ─────────────────────────────────────────────
PS_ROW_RE = re.compile(r'<tr class="group.*?</tr>', re.S)
PS_LINK_RE = re.compile(
    r'href="/database/wordpress/(plugin|theme)/([^/"]+)/vulnerability/([^"]+)"')
REL_TIME_RE = re.compile(
    r'(\d+)\s*(minute|min|hour|hr|day|week)s?\s+ago|(\d{2})/(\d{2})/(\d{4})', re.I)


def _fetch_html(url: str, timeout: int = 45) -> str:
    req = urllib.request.Request(url, headers={
        "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                      "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
        "Accept-Language": "en-US,en;q=0.9",
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read().decode("utf-8", errors="replace")
    except Exception as e:
        print(f"[WARN] HTTP GET {url}: {e}")
        return ""


def _age_hours(txt: str):
    """Parse '3 hours ago' / '04/12/2026' into age in hours (None if unknown)."""
    m = REL_TIME_RE.search(txt)
    if not m:
        return None
    if m.group(1):
        n, unit = int(m.group(1)), m.group(2).lower()
        return n * {"minute": 1 / 60, "min": 1 / 60, "hour": 1,
                    "hr": 1, "day": 24, "week": 168}[unit]
    d, mo, y = int(m.group(3)), int(m.group(4)), int(m.group(5))
    try:
        dt = datetime(y, mo, d, tzinfo=timezone.utc)
    except ValueError:
        return None
    return (datetime.now(timezone.utc) - dt).total_seconds() / 3600


def _kw_hit(text: str, kw: str) -> bool:
    """Keyword match that keeps short tokens ('rce', 'xss') on word boundaries.

    Plain substring matching classified "WooCommerce" / "source" as RCE.
    """
    if len(kw) <= 6 and re.fullmatch(r"[a-z0-9_-]+", kw):
        return re.search(rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])", text) is not None
    return kw in text


def classify_text_type(text: str) -> str:
    """Classify vulnerability type from an advisory title."""
    t = text.lower()
    ordered = [
        ("sql_injection", ["sql injection", "sqli"]),
        ("deserialization", ["deserialization", "unserialize", "object injection"]),
        ("rce", ["remote code execution", "rce", "code execution", "command injection",
                 "code injection", "arbitrary file upload", "file upload"]),
        ("ssrf", ["server-side request forgery", "ssrf"]),
        ("file_deletion", ["arbitrary file deletion", "file deletion", "delete files",
                           "unlink"]),
        # "Arbitrary File Read"/"File Download" advisories (CWE-22) are the read
        # side of the traversal family, but the include rules under lfi.* do not
        # cover file-read sinks (file_get_contents/readfile/fopen).  They get
        # their own class so coverage is judged against a file-read rule only.
        ("file_read", ["arbitrary file read", "file read", "arbitrary file download",
                       "file download", "arbitrary file disclosure"]),
        ("lfi", ["local file inclusion", "path traversal", "directory traversal",
                 "file inclusion"]),
        ("xss", ["cross-site scripting", "xss", "content injection"]),
        ("csrf", ["cross-site request forgery", "csrf"]),
        # Order before idor: "does not verify the signature" also matches
        # idor's "does not verify".
        ("signature_forgery", ["signature forgery", "forged signature",
                              "forgeable signature", "forge a valid",
                              "signing key", "hmac",
                              "notification signature"]),
        ("idor", ["insecure direct object reference", "idor",
                  "broken access control", "missing authorization",
                  "missing capability", "arbitrary post", "arbitrary option"]),
        # CBC token whose IV/ciphertext come from the request (Rencontre
        # CVE-2026-118236, "Authentication Bypass via CBC Bitflipping"): the
        # crypto call is the flaw, so it gets its own class and must precede
        # privilege_escalation, which claims every "authentication bypass"
        # title.  Coverage maps to open PR #276.
        ("auth_token_forgery", ["cbc bitflipping", "cbc bit-flipping",
                                "initialization vector", "iv bytes",
                                "aes-256-cbc", "openssl_decrypt",
                                "unauthenticated encryption"]),
        ("privilege_escalation", ["privilege escalation", "subscriber", "contributor",
                                  "admin+", "authentication bypass",
                                  "broken authentication"]),
        ("information_disclosure", ["sensitive information", "information disclosure",
                                    "information exposure", "exposure of sensitive"]),
        # Patchstack's own class name for CWE-538/CWE-215 ("Sensitive Data Exposure")
        # and the NVD title "Insertion of Sensitive Information into ... File/Debugging
        # Code" share no keyword with information_disclosure above, so they used to
        # classify as "unknown" and render as no_mapping in the tracking comment.
        ("data_exposure", ["sensitive data exposure", "sensitive data", "debugging code"]),
        ("auth_bypass", ["otp", "one-time password", "password reset"]),
        # Patchstack titles use "Denial of Service" / "Allocation of Resources
        # Without Limits"; unclassified they render as unknown/no_mapping.
        ("dos", ["denial of service", "denial-of-service",
                 "allocation of resources without limits",
                 "resource consumption", "without limits or throttling",
                 "rate limiting"]),
        ("subscriber_data_access", ["export", "backup"]),
    ]
    for vtype, kws in ordered:
        if any(_kw_hit(t, k) for k in kws):
            return vtype
    return "unknown"


def fetch_patchstack_disclosures() -> list:
    """Scrape the Patchstack database listing (most recent disclosures first).

    The UNFILTERED listing (/database/) is npm-dominated: on 2026-11-29 the
    first page held 17 npm rows and only 3 WordPress rows (a ~22 h window),
    while ?platform=wordpress carried 20 WP rows spanning ~2 days.  Reading
    the unfiltered page therefore lost every WP advisory older than ~22 h,
    silently and permanently once the rows scrolled off the page.  Query the
    WordPress-filtered listing instead.

    `?page=` is ignored by that view (pages 1-3 return byte-identical HTML),
    so rows are deduped by id and the log line reports unique rows.
    """
    out = []
    seen_ids = set()
    for page in range(1, PATCHSTACK_PAGES + 1):
        url = "https://patchstack.com/database/?platform=wordpress"
        if page > 1:
            url += f"&page={page}"
        html = _fetch_html(url)
        if not html:
            continue
        rows = PS_ROW_RE.findall(html)
        print(f"[INFO] Patchstack page {page}: {len(rows)} rows")
        for row in rows:
            link = PS_LINK_RE.search(row)
            if not link:
                continue
            kind, slug, vuln_path = link.group(1), link.group(2), link.group(3)
            text = re.sub(r"<[^>]+>", " ", row)
            text = re.sub(r"\s+", " ", html_lib.unescape(text)).strip()
            age_h = _age_hours(text)
            if age_h is None or age_h > PATCHSTACK_MAX_AGE_H:
                continue
            title = PS_TITLE_RE.sub(" ", text.split("vulnerability")[0]).strip()
            title = re.sub(r"\s+", " ", title).strip(" |")
            exploited = bool(re.search(r"exploited in the wild|actively exploited", text, re.I))
            version = (re.search(r"<=\s*([\w\.\-]+)", title) or [None, ""])[1]
            item_id = f"PATCHSTACK-{slug}-{vuln_path[:60]}"
            if item_id in seen_ids:
                continue
            seen_ids.add(item_id)
            out.append({
                "id": item_id,
                "plugin_slug": slug,
                "kind": kind,
                "title": title,
                "display": f"{slug} {version}".strip(),
                "vuln_type": classify_text_type(title),
                "age_hours": round(age_h, 1),
                "is_exploited": exploited,
                "url": f"https://patchstack.com/database/wordpress/{kind}/{slug}/vulnerability/{vuln_path}",
                "source": "patchstack",
            })
    print(f"[INFO] Patchstack: {len(out)} disclosures within {PATCHSTACK_MAX_AGE_H}h")
    return out


PS_TITLE_RE = re.compile(r"^\s*[\d.]+\s*")


def enrich_patchstack_kev(disclosures: list) -> int:
    """Set `is_exploited` from the advisory DETAIL page.

    The WordPress listing does not carry the KEV badge, so the listing-level
    regex in `fetch_patchstack_disclosures` misses real KEV advisories
    (2026-12-07: `kubio` "Cross-Site Scripting to RCE via Supply Chain
    Compromise" was KEV on its detail page, unbadged on the list).  Fetch the
    detail page only for rows not already flagged, so a run costs at most one
    request per new disclosure.  Never let a fetch failure clear an existing
    flag or abort the cycle: a 403 burst leaves the row unflagged and the
    caller reports KEV as unconfirmed for that cycle.  Returns the number of
    newly flagged rows.
    """
    flagged = 0
    for i, d in enumerate(disclosures):
        if d.get("is_exploited"):
            continue
        if i:
            time.sleep(1.0)  # Patchstack 403s on a tight detail-page burst
        html = _fetch_html(d.get("url", ""))
        if not html:
            time.sleep(15)
            html = _fetch_html(d.get("url", ""))
        if not html:
            d["kev_unconfirmed"] = True
            continue
        text = re.sub(r"<script.*?</script>", " ", html, flags=re.S | re.I)
        text = re.sub(r"<style.*?</style>", " ", text, flags=re.S | re.I)
        text = re.sub(r"<[^>]+>", " ", text)
        text = re.sub(r"\s+", " ", html_lib.unescape(text))
        # "Known to be exploited" only: a bare KEV grep also matches the
        # researcher name "Kevin Whelan".
        if re.search(r"Known to be exploited", text, re.I):
            d["is_exploited"] = True
            flagged += 1
    return flagged


# ─────────────────────────────────────────────
# SOURCE 3: Exploit-DB (public exploit code)
# ─────────────────────────────────────────────
def fetch_exploitdb_wordpress() -> list:
    """Recent Exploit-DB entries that target WordPress plugins/themes."""
    url = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
    csv_text = _fetch_html(url, timeout=120)
    if not csv_text:
        print("[WARN] Exploit-DB CSV unavailable")
        return []
    out = []
    today = datetime.now(timezone.utc).date()
    for r in csv.DictReader(io.StringIO(csv_text)):
        d = None
        for field in ("date_added", "date_published"):
            try:
                d = datetime.strptime((r.get(field) or "").strip(), "%Y-%m-%d").date()
                break
            except ValueError:
                continue
        if not d or (today - d).days > EXPLOITDB_LOOKBACK_DAYS:
            continue
        blob = " ".join((r.get(k) or "") for k in ("description", "tags", "file", "platform")).lower()
        if "wordpress" not in blob and "woocommerce" not in blob:
            continue
        out.append({
            "id": f"EDB-{r.get('id')}",
            "plugin_slug": (r.get("description") or "")[:60],
            "title": r.get("description", ""),
            "vuln_type": classify_text_type(r.get("description", "")),
            "date": str(d),
            "url": f"https://www.exploit-db.com/exploits/{r.get('id')}",
            "source": "exploitdb",
            "is_exploited": True,
        })
    print(f"[INFO] Exploit-DB: {len(out)} WordPress exploits in last {EXPLOITDB_LOOKBACK_DAYS}d")
    return out


# ─────────────────────────────────────────────
# EXISTING RULE ANALYSIS
# ─────────────────────────────────────────────
def load_existing_rules() -> dict:
    """Load all existing semgrep rules and index them by category."""
    rules = {}
    for yaml_file in RULES_DIR.rglob("*.yaml"):
        try:
            with open(yaml_file) as f:
                content = f.read()
            # Extract rule IDs
            ids = re.findall(r'-\s*id:\s*(.+)', content)
            # Extract patterns
            patterns = re.findall(r'-\s*pattern(?:-regex)?:\s*(.+)', content)
            # Determine category from path
            rel_path = str(yaml_file.relative_to(RULES_DIR))
            category = rel_path.split('/')[0] if '/' in rel_path else 'root'
            subcategory = rel_path.split('/')[1] if len(rel_path.split('/')) > 1 else 'root'

            for rule_id in ids:
                rule_id = rule_id.strip()
                rules[rule_id] = {
                    "file": str(yaml_file),
                    "patterns": patterns,
                    "category": category,
                    "subcategory": subcategory,
                    "path": rel_path,
                }
        except Exception as e:
            print(f"[WARN] Could not parse {yaml_file}: {e}")
    return rules


def analyze_coverage(vuln_type: str, vuln_pattern: str, existing_rules: dict) -> dict:
    """Determine if existing rules would catch this vulnerability pattern."""
    # Map vuln types to rule categories that should cover them
    category_mapping = {
        # rule_patterns are substrings of real rule ids (php/**/*.yaml); they are
        # the only coverage signal — keep them in sync with the rule inventory.
        "sql_injection": {
            "rule_patterns": ["sqli", "wpdb", "direct_db_query"],
            "pattern_keywords": ["wpdb", "query", "prepare", "sql"],
        },
        "xss": {
            "rule_patterns": ["xss"],
            "pattern_keywords": ["echo", "print", "esc_html", "esc_attr"],
        },
        "rce": {
            "rule_patterns": ["rce", "dynamic_function_call", "call_user_func_user_input",
                              "create_function"],
            "pattern_keywords": ["eval", "exec", "system", "passthru", "shell_exec"],
        },
        "ssrf": {
            "rule_patterns": ["ssrf"],
            "pattern_keywords": ["file_get_contents", "curl", "wp_remote", "fsockopen"],
        },
        "lfi": {
            "rule_patterns": ["lfi", "dynamic_include"],
            "pattern_keywords": ["include", "require", "path", "directory"],
        },
        # File-read sinks are a separate family: lfi.* rules match include/require
        # only, so matching them here would report a false "strong" for a
        # file_get_contents()-style traversal (draft rule: .lfi.file_read_traversal).
        "file_read": {
            "rule_patterns": ["file_read", "file_read_traversal"],
            "pattern_keywords": ["file_get_contents", "readfile", "fopen", "file"],
        },
        "file_deletion": {
            "rule_patterns": ["file_deletion", "unlink", "wp_delete_file"],
            "pattern_keywords": ["unlink", "delete file"],
        },
        "csrf": {
            "rule_patterns": ["csrf", "nonce"],
            "pattern_keywords": ["nonce", "verify", "wp_nonce"],
        },
        # No creditable rule family today.  `coding-standards.auth.current_user_can`
        # and `...auth.hardcoded_capability` are coding-standard lints (does this
        # file call current_user_can at all / is the capability a literal), not
        # taint checks for an object-level ownership decision: they matched every
        # CWE-862/269 advisory and reported `partial (2 rules)`, which read as
        # CAUGHT for 3 consecutive cycles (11 items on 2026-12-11 04:31 alone).
        # The real class lives in open PR #268/#272 (CWE-862/639 request→record
        # writes) and #73/#64/#79 (capability/role creation), so no_mapping is
        # the honest verdict until one merges.  `global_override` does not exist
        # in php/ either — it was a stale pattern name.
        "privilege_escalation": {
            "rule_patterns": [],
            "pattern_keywords": ["capability", "role", "privilege"],
        },
        "deserialization": {
            "rule_patterns": ["deserial", "unserialize"],
            "pattern_keywords": ["unserialize", "maybe_unserialize"],
        },
        # Same debt as privilege_escalation: the only rule ids matching
        # "auth."/"capabilit" are the two coding-standard lints, so every
        # broken-access-control advisory (CWE-639/284/862/863) reported
        # `partial (2 rules)` = false CAUGHT.  Object-level ownership needs a
        # taint rule (open #268 request→record writes, #265 non-public posts,
        # #238 attachment deletion), not a lint that fires on the presence of
        # current_user_can() anywhere in the file.
        "idor": {
            "rule_patterns": [],
            "pattern_keywords": ["capability", "current_user_can", "authorization"],
        },
        "information_disclosure": {
            "rule_patterns": ["info_disclosure", "information"],
            "pattern_keywords": ["phpinfo", "var_dump", "print_r", "backtrace"],
        },
        # CWE-434 unrestricted upload: php/ still has no upload rule (open PR
        # #201 `php-wordpress-file-upload-client-controlled-destination`), so
        # whatever the pattern list grows into must be a real sink id.  Until
        # then the class resolves to no_mapping instead of inheriting the
        # rce.eval/exec family, which cannot see move_uploaded_file()/$_FILES.
        "file_upload": {
            "rule_patterns": ["file_upload", "move_uploaded_file"],
            "pattern_keywords": ["move_uploaded_file", "upload", "$_files"],
        },
        # "Sensitive data written to a web-reachable file" (CWE-538).  The
        # debug-dump rules under info_disclosure.* only catch print_r/var_dump/
        # phpinfo style leaks, so this class has its own rule family:
        # data_exposure.uploads.request_dump (payload under wp-content/uploads)
        # and data_exposure.plugin_dir.error_log_dump (log inside the plugin
        # directory).
        "data_exposure": {
            "rule_patterns": ["data_exposure"],
            "pattern_keywords": ["file_put_contents", "error_log", "debug"],
        },
        "auth_bypass": {
            "rule_patterns": ["auth.", "password", "login"],
            "pattern_keywords": ["auth", "login", "otp"],
        },
        # Forgeable CBC token: covered only by php/wordpress/auth/* — open PR
        # #276 (token_iv_from_request).  Nothing in php/wordpress/ today carries
        # "auth", so an unmapped class is the honest verdict rather than
        # inheriting the auth_bypass lint credit.
        "auth_token_forgery": {
            "rule_patterns": ["token_iv_from_request"],
            "pattern_keywords": ["openssl_decrypt", "initialization vector"],
        },
        # An open redirect is only "covered" by the SafeRedirect taint rule
        # (wp_redirect() fed from a superglobal, esc_url_raw/wp_sanitize_redirect
        # as sanitizers).  wp_safe_redirect() itself is the mitigation, so a rule
        # id containing "redirect" is the right signal here.
        "open_redirect": {
            "rule_patterns": ["redirect"],
            "pattern_keywords": ["wp_redirect", "wp_safe_redirect", "esc_url_raw"],
        },
    }
    mapping = category_mapping.get(vuln_type, {})
    if not mapping:
        return {"covered": False, "coverage_type": "no_mapping", "matching_rules": []}

    relevant_patterns = mapping.get("rule_patterns", [])
    relevant_keywords = mapping.get("pattern_keywords", [])

    # An empty pattern list is a deliberate "no creditable rule exists yet"
    # (idor / privilege_escalation / file_upload), not a silent zero.  Returning
    # no_mapping keeps the item visible as MISSED instead of covered=False with
    # no explanation.
    if not relevant_patterns:
        return {"covered": False, "coverage_type": "no_mapping", "matching_rules": []}

    # Find rules that match this vulnerability type by rule-id substring.
    # NOTE: an earlier version also matched free-text patterns scraped from the
    # whole YAML file, which made nearly every finding look "strongly covered"
    # (e.g. RCE matching sqli rules). Rule-id matching is the honest signal.
    matching_rules = []
    for rule_id in existing_rules:
        if any(p in rule_id.lower() for p in relevant_patterns):
            matching_rules.append(rule_id)

    # Determine coverage quality
    if len(matching_rules) >= 3:
        coverage = "strong"
    elif len(matching_rules) >= 1:
        coverage = "partial"
    else:
        coverage = "none"

    return {
        "covered": len(matching_rules) > 0,
        "coverage_type": coverage,
        "matching_rules": matching_rules[:10],  # Limit for readability
    }


# ─────────────────────────────────────────────
# TRACKING ISSUE COMMENT
# ─────────────────────────────────────────────
def render_item(vuln: dict, coverage: dict) -> str:
    """One markdown bullet describing an analysed item."""
    label = vuln.get("cve_id") or vuln.get("display") or vuln.get("id", "?")
    flag = " 🚨 **ACTIVELY EXPLOITED**" if vuln.get("is_exploited") else ""
    slug = vuln.get("plugin_slug", "?")
    vtype = vuln.get("vuln_type", "unknown")
    line = f"- **{label}** — `{slug}` ({vtype}){flag}\n"
    if vuln.get("vuln_pattern"):
        line += f"  - Pattern: {vuln['vuln_pattern']}\n"
    if vuln.get("title") and vuln.get("source") != "nvd":
        title = re.sub(r"\s+", " ", str(vuln["title"]))[:120]
        line += f"  - Advisory: {title}\n"
    if coverage:
        rules = ", ".join(f"`{r}`" for r in coverage["matching_rules"][:3])
        line += (f"  - Coverage: {coverage['coverage_type']} "
                 f"({len(coverage['matching_rules'])} rules)"
                 + (f" — {rules}" if rules else "") + "\n")
    if vuln.get("url"):
        line += f"  - Source: <{vuln['url']}>\n"
    return line


def update_tracking_issue(sections: dict, counts: dict):
    """Add one comment to the tracking issue, broken out per source channel."""
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    body = f"## 📊 WP Vuln Monitor — {timestamp}\n\n"
    body += (f"**New items**: {counts['total']} "
             f"(NVD {counts['nvd']} · Patchstack {counts['patchstack']} · Exploit-DB {counts['edb']})  \n")
    body += f"**Caught by existing rules**: {counts['caught']}  \n"
    body += f"**Not covered (new rules needed)**: {counts['missed']}\n"

    titles = {
        "nvd": "1️⃣ NVD CVEs",
        "patchstack": "2️⃣ Patchstack disclosures",
        "exploitdb": "3️⃣ Exploit-DB exploits",
    }
    for key in ("nvd", "patchstack", "exploitdb"):
        items = sections.get(key, [])
        if not items:
            body += f"\n### {titles[key]}\n\n_None new in this cycle._\n"
            continue
        caught = [i for i in items if i["coverage"]["covered"]]
        missed = [i for i in items if not i["coverage"]["covered"]]
        exploited = [i for i in items if i["vuln"].get("is_exploited")]
        type_counts = {}
        for i in items:
            t = i["vuln"].get("vuln_type", "unknown")
            type_counts[t] = type_counts.get(t, 0) + 1
        summary = ", ".join(f"{t} {n}" for t, n in sorted(type_counts.items(), key=lambda x: -x[1]))
        body += f"\n### {titles[key]} — {len(items)} new\n\n"
        body += f"_By type: {summary}_\n\n"

        # Uncovered + exploited are always listed; covered items are sampled to
        # keep the comment under GitHub's size limit on busy days.
        show = missed + [i for i in exploited if i not in missed][:MAX_LISTED]
        if show:
            body += "**❌ Not covered / actively exploited**\n\n"
            body += "".join(render_item(i["vuln"], i["coverage"] if i["coverage"]["covered"] else None)
                            + "\n" for i in show)
        remaining = [i for i in caught if i not in show]
        if remaining:
            body += f"**✅ Covered by existing rules** ({len(remaining)})\n\n"
            body += "".join(render_item(i["vuln"], i["coverage"]) + "\n"
                            for i in remaining[:MAX_LISTED])
            if len(remaining) > MAX_LISTED:
                body += f"\n_…and {len(remaining) - MAX_LISTED} more covered findings (all recorded in monitor state)._\n"

    body += "\n---\n*Auto-generated by WordPress Vulnerability Monitor (NVD + Patchstack + Exploit-DB)*\n"

    if DRY_RUN:
        Path("/tmp/comment_body.md").write_text(body)
        print(f"[DRY] comment body chars={len(body)} -> /tmp/comment_body.md")
        return
    comment = gh_api_json(
        f"repos/ai-anant/codevigilant_semgrep_rules/issues/{TRACKING_ISSUE}/comments",
        json.dumps({"body": body}),
        method="POST",
    )
    if comment:
        print(f"[INFO] Added comment to issue #{TRACKING_ISSUE}")


# ─────────────────────────────────────────────
# MAIN WORKFLOW
# ─────────────────────────────────────────────
def main():
    print(f"[INFO] WordPress Vulnerability Monitor starting at "
          f"{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}")
    state = load_state()
    processed = set(state.get("processed_cves", []))
    seen_disc = set(state.get("seen_disclosures", []))
    seen_expl = set(state.get("seen_exploits", []))

    # ── 1. Collect from all three channels ──────────────────────────────
    nvd_all = fetch_nvd_wordpress_cves()
    nvd_gap = fetch_nvd_structured_gap(parse_state_time(state.get("last_check")))
    nvd_win = fetch_nvd_structured_window(LOOKBACK_DAYS)
    already = {v.get("cve_id") for v in nvd_all}
    added = [i for i in nvd_gap if i["cve_id"] not in already]
    nvd_all.extend(added)
    print(f"[INFO] NVD total after structured gap sweep: {len(nvd_all)} "
          f"(+{len(added)} new ids)")
    already = {v.get("cve_id") for v in nvd_all}
    added_win = [i for i in nvd_win if i["cve_id"] not in already]
    nvd_all.extend(added_win)
    print(f"[INFO] NVD total after structured window sweep: {len(nvd_all)} "
          f"(+{len(added_win)} new ids)")
    ps_all = fetch_patchstack_disclosures()
    edb_all = fetch_exploitdb_wordpress()

    new_nvd, new_ps, new_edb = [], [], []
    seen_ids = set()
    for v in nvd_all:
        cid = v.get("cve_id", "")
        if cid and cid not in processed and cid not in seen_ids:
            seen_ids.add(cid)
            v["source"] = "nvd"
            v["cve_id"] = cid
            new_nvd.append(v)

    seen_ids.clear()
    # One advisory normally appears twice — as an NVD CVE entry and as the
    # Patchstack disclosure it originated from.  Counting both reports the same
    # gap twice, so drop a disclosure that this cycle already saw from NVD with
    # the same plugin slug and vulnerability class.
    nvd_pairs = {
        ((v.get("plugin_slug") or "").strip().lower(), v.get("vuln_type", "unknown"))
        for v in new_nvd
        if v.get("plugin_slug")
    }
    cross_channel_dupes = 0
    dropped_disc = set()
    for d in ps_all:
        did = d["id"]
        if did in seen_disc or did in seen_ids:
            continue
        if ((d.get("plugin_slug") or "").strip().lower(), d.get("vuln_type", "unknown")) in nvd_pairs:
            cross_channel_dupes += 1
            # Mark as consumed, otherwise the same disclosure resurfaces as
            # "new" on the next cycle now that its CVE is already processed.
            dropped_disc.add(did)
            continue
        seen_ids.add(did)
        new_ps.append(d)
    if cross_channel_dupes:
        print(f"[INFO] Dropped {cross_channel_dupes} disclosure(s) already reported via NVD")

    seen_ids.clear()
    for e in edb_all:
        eid = e["id"]
        if eid in seen_expl or eid in seen_ids:
            continue
        seen_ids.add(eid)
        new_edb.append(e)

    total_new = len(new_nvd) + len(new_ps) + len(new_edb)
    if new_ps:
        # The listing omits the KEV badge; confirm against detail pages.
        kev_n = enrich_patchstack_kev(new_ps)
        print(f"[INFO] Patchstack KEV (detail-page check): {kev_n} new flagged")
    print(f"[INFO] New: NVD={len(new_nvd)} Patchstack={len(new_ps)} Exploit-DB={len(new_edb)}")

    if not total_new:
        print("[INFO] No new WordPress CVEs / disclosures / exploits detected in this cycle.")
        save_state(state)
        return

    # ── 2. Coverage analysis ────────────────────────────────────────────
    existing_rules = load_existing_rules()
    print(f"[INFO] Loaded {len(existing_rules)} existing rules")

    def analyse(items):
        out = []
        for v in items:
            vtype = v.get("vuln_type", "unknown")
            cov = analyze_coverage(vtype, v.get("vuln_pattern", ""), existing_rules)
            status = "CAUGHT" if cov["covered"] else "MISSED"
            print(f"  {'✅' if cov['covered'] else '❌'} {v.get('cve_id') or v.get('id')} "
                  f"[{vtype}] -> {status} ({cov['coverage_type']}, {len(cov['matching_rules'])} rules)")
            out.append({"vuln": v, "coverage": cov})
        return out

    sections = {
        "nvd": analyse(new_nvd),
        "patchstack": analyse(new_ps),
        "exploitdb": analyse(new_edb),
    }
    flat = [i for s in sections.values() for i in s]
    caught_n = sum(1 for i in flat if i["coverage"]["covered"])

    # ── 3. Report ───────────────────────────────────────────────────────
    update_tracking_issue(sections, {
        "total": total_new,
        "nvd": len(new_nvd),
        "patchstack": len(new_ps),
        "edb": len(new_edb),
        "caught": caught_n,
        "missed": len(flat) - caught_n,
    })

    # ── 4. Persist state ────────────────────────────────────────────────
    processed.update(v["cve_id"] for v in new_nvd)
    seen_disc.update(d["id"] for d in new_ps)
    seen_disc.update(dropped_disc)
    seen_expl.update(e["id"] for e in new_edb)
    state["processed_cves"] = sorted(processed)
    state["seen_disclosures"] = sorted(seen_disc)
    state["seen_exploits"] = sorted(seen_expl)
    if DRY_RUN:
        print("[DRY] state not saved")
    else:
        save_state(state)

    print("\n[DONE]")
    print(f"  - analysed: {total_new} (NVD {len(new_nvd)}, Patchstack {len(new_ps)}, EDB {len(new_edb)})")
    print(f"  - caught: {caught_n}   not covered: {len(flat) - caught_n}")
    for i in flat:
        if not i["coverage"]["covered"]:
            v = i["vuln"]
            print(f"    MISSED {v.get('cve_id') or v.get('id')}: "
                  f"{v.get('plugin_slug')} ({v.get('vuln_type')})")


if __name__ == "__main__":
    main()
