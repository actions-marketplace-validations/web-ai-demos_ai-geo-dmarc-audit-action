#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
GitHub_Marketplace_Action/audit_action.py
100% Python Standard Library CI/CD Auditor for GitHub Actions Marketplace:
Audits any live URL for AI Search Visibility (GEO: /llms.txt, robots.txt, JSON-LD),
EU Accessibility & Privacy (WCAG / EAA / HSTS), and Email Anti-Spam DNS (SPF & _dmarc).
"""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Tuple


class _DomAuditParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.html_lang = ""
        self.in_title = False
        self.title = ""
        self.meta_desc = ""
        self.jsonld_count = 0
        self.img_total = 0
        self.img_missing_alt = 0
        self.has_main = False
        self.has_privacy_link = False
        self._cur_href = ""

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        amap = {k.lower(): (v if v is not None else "") for k, v in attrs}
        if t == "html" and not self.html_lang:
            self.html_lang = amap.get("lang", "").strip()
        elif t == "title":
            self.in_title = True
        elif t == "meta" and amap.get("name", "").lower() == "description":
            self.meta_desc = amap.get("content", "").strip()
        elif t == "script" and "ld+json" in amap.get("type", "").lower():
            self.jsonld_count += 1
        elif t == "img":
            self.img_total += 1
            attr_names = {k.lower() for k, _ in attrs}
            if "alt" not in attr_names:
                self.img_missing_alt += 1
        elif t == "main" or amap.get("role", "").lower() == "main":
            self.has_main = True
        elif t == "a":
            self._cur_href = amap.get("href", "").lower()
            if any(k in self._cur_href for k in ("privacy", "gdpr", "confidentialitate", "datenschutz")):
                self.has_privacy_link = True

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "title":
            self.in_title = False
        elif tag.lower() == "a":
            self._cur_href = ""

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title += data
        if self._cur_href and any(k in data.lower() for k in ("privacy", "gdpr", "confidentialitate", "datenschutz")):
            self.has_privacy_link = True


def _fetch_url(url: str, timeout: float = 8.0) -> Tuple[int, str, Dict[str, str]]:
    req = urllib.request.Request(url, headers={"User-Agent": "GitHub-Action-AI-GEO-Auditor/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(200_000).decode("utf-8", errors="replace")
            hdrs = {k.lower(): str(v) for k, v in resp.headers.items()}
            return int(resp.status or 200), body, hdrs
    except urllib.error.HTTPError as exc:
        hdrs = {k.lower(): str(v) for k, v in (exc.headers.items() if exc.headers else [])}
        return int(exc.code or 500), "", hdrs
    except Exception:
        return 0, "", {}


def _doh_txt(name: str, timeout: float = 5.0) -> List[str]:
    u = f"https://dns.google/resolve?name={urllib.parse.quote(name)}&type=TXT"
    status, body, _ = _fetch_url(u, timeout=timeout)
    if status != 200 or not body:
        return []
    try:
        data = json.loads(body)
    except Exception:
        return []
    out: List[str] = []
    for ans in data.get("Answer") or []:
        raw = str(ans.get("data") or "").strip()
        if raw.startswith('"') and raw.endswith('"'):
            raw = raw[1:-1].replace('" "', "")
        if raw:
            out.append(raw)
    return out


def run_ci_audit(
    raw_url: str,
    html_override: Optional[str] = None,
    headers_override: Optional[Dict[str, str]] = None,
    llms_override: Optional[str] = None,
    robots_override: Optional[str] = None,
    dns_override: Optional[Dict[str, List[str]]] = None,
) -> Dict[str, Any]:
    clean = raw_url.strip()
    if not clean.startswith(("http://", "https://")):
        clean = "https://" + clean
    parsed = urllib.parse.urlparse(clean)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    host = (parsed.netloc or "").split(":")[0].lower().lstrip("www.")

    if html_override is not None:
        html_body = html_override
        hdrs = {k.lower(): str(v) for k, v in (headers_override or {}).items()}
        llms_txt = llms_override or ""
        robots_txt = robots_override or ""
    else:
        _, html_body, hdrs = _fetch_url(clean)
        st_l, llms_b, _ = _fetch_url(f"{origin}/llms.txt")
        llms_txt = llms_b if st_l == 200 else ""
        st_r, rob_b, _ = _fetch_url(f"{origin}/robots.txt")
        robots_txt = rob_b if st_r == 200 else ""

    if dns_override is not None:
        root_txt = list(dns_override.get("TXT") or [])
        dmarc_txt = list(dns_override.get("DMARC") or [])
    else:
        root_txt = _doh_txt(host)
        dmarc_txt = _doh_txt(f"_dmarc.{host}")

    parser = _DomAuditParser()
    try:
        parser.feed(html_body)
    except Exception:
        pass

    findings: List[str] = []

    # 1. AI Search GEO Score
    geo = 100
    has_llms = len(llms_txt.strip()) > 25 and "<html" not in llms_txt[:120].lower()
    if not has_llms:
        geo -= 34
        findings.append("Missing `/llms.txt` machine-readable summary for ChatGPT, Perplexity & Claude.")
    if parser.jsonld_count == 0:
        geo -= 28
        findings.append("No `Schema.org` JSON-LD `<script type='application/ld+json'>` detected.")
    if re.search(r"gptbot[\s\S]{0,50}disallow:\s*/\s*$", robots_txt, flags=re.I | re.M):
        geo -= 22
        findings.append("`robots.txt` explicitly blocks AI Search crawlers (`GPTBot`).")
    elif not re.search(r"oai-searchbot|perplexitybot|gptbot", robots_txt, flags=re.I):
        geo -= 10
        findings.append("`robots.txt` lacks explicit allow rules for `OAI-SearchBot` & `PerplexityBot`.")
    if not parser.meta_desc:
        geo -= 10
        findings.append("Missing `<meta name='description'>`.")
    geo = max(8, min(100, geo))

    # 2. EU Accessibility (EAA / WCAG) & Security Score
    eaa = 100
    if parsed.scheme != "https":
        eaa -= 30
        findings.append("Target URL is not using HTTPS.")
    if not parser.html_lang:
        eaa -= 18
        findings.append("Missing `<html lang='...'>` attribute (WCAG 3.1.1).")
    if parser.img_missing_alt > 0:
        eaa -= min(24, 6 + parser.img_missing_alt * 3)
        findings.append(f"{parser.img_missing_alt} `<img>` element(s) missing `alt` attributes (WCAG 1.1.1).")
    if not parser.has_main:
        eaa -= 10
        findings.append("Missing `<main>` landmark element.")
    if not parser.has_privacy_link:
        eaa -= 12
        findings.append("No visible Privacy / GDPR policy link detected.")
    if "strict-transport-security" not in hdrs:
        eaa -= 8
        findings.append("Missing `Strict-Transport-Security` (HSTS) response header.")
    eaa = max(10, min(100, eaa))

    # 3. Email Anti-Spam DMARC & SPF Score
    spf_recs = [t for t in root_txt if t.lower().startswith("v=spf1")]
    dmarc_recs = [t for t in dmarc_txt if "v=dmarc1" in t.lower()]
    dmarc_sc = 100
    if not spf_recs:
        dmarc_sc -= 42
        findings.append(f"Missing `SPF (v=spf1)` DNS record on `{host}`.")
    elif len(spf_recs) > 1:
        dmarc_sc -= 30
        findings.append(f"Multiple conflicting SPF records on `{host}` (`PermError`).")
    if not dmarc_recs:
        dmarc_sc -= 45
        findings.append(f"Missing `_dmarc.{host}` anti-spoofing DNS record.")
    elif re.search(r"p\s*=\s*none", dmarc_recs[0], flags=re.I):
        dmarc_sc -= 22
        findings.append(f"Weak `_dmarc.{host}` policy (`p=none` monitoring only).")
    dmarc_sc = max(8, min(100, dmarc_sc))

    overall = int(round((geo + eaa + dmarc_sc) / 3))

    md_lines = [
        f"## 🛡️ AI Search (GEO), EU Accessibility & DMARC Report — `{host}`",
        "",
        "| Pillar | Score | Status |",
        "| :--- | :---: | :--- |",
        f"| **ChatGPT & Perplexity Visibility (GEO)** | **{geo}/100** | `llms.txt`: {'✅' if has_llms else '❌'} • JSON-LD: `{parser.jsonld_count}` |",
        f"| **EU Accessibility (WCAG/EAA) & HSTS** | **{eaa}/100** | `lang`: {'✅' if parser.html_lang else '❌'} • Missing `alt`: `{parser.img_missing_alt}` |",
        f"| **Email Deliverability (SPF / DMARC)** | **{dmarc_sc}/100** | SPF: `{len(spf_recs)}` • DMARC: {'✅' if dmarc_recs else '❌'} |",
        f"| **Overall 2026 Readiness** | **{overall}/100** | {len(findings)} actionable item(s) |",
        "",
    ]
    if findings:
        md_lines.append("### 🔍 Actionable Gaps")
        for item in findings:
            md_lines.append(f"- ⚠️ {item}")
        md_lines.append("")

    md_lines.extend(
        [
            "### ⚡ Free Generators & Turnkey Remediation",
            "- 🛠 [Free Online `llms.txt`, JSON-LD & Live DMARC Generators](https://web-ai-demos.github.io/demos/)",
            "- 🤖 [AI Business Ops & Automation Toolkit (Python + 3 `n8n` Workflows — $39)](https://acghitza.gumroad.com/l/spumze)",
            "- 🚀 [Turnkey Done-For-You GEO, WCAG/EAA & DMARC Implementation (€199)](https://buy.stripe.com/eVqcMY3ribYA98Md0Y1RC01)",
            "",
        ]
    )

    return {
        "domain": host,
        "geo_score": geo,
        "eaa_score": eaa,
        "dmarc_score": dmarc_sc,
        "overall_score": overall,
        "findings": findings,
        "summary_markdown": "\n".join(md_lines),
    }


def main() -> int:
    target = (os.environ.get("INPUT_URL") or "").strip()
    if not target:
        print("::error::Missing required `url` input.")
        return 1
    min_sc = int((os.environ.get("INPUT_MIN_SCORE") or "60").strip() or "60")
    fail_on = (os.environ.get("INPUT_FAIL_ON_THRESHOLD") or "false").strip().lower() == "true"

    res = run_ci_audit(target)
    print(res["summary_markdown"])

    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        with open(step_summary, "a", encoding="utf-8") as sf:
            sf.write(res["summary_markdown"] + "\n")

    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as of:
            of.write(f"geo_score={res['geo_score']}\n")
            of.write(f"eaa_score={res['eaa_score']}\n")
            of.write(f"dmarc_score={res['dmarc_score']}\n")
            of.write(f"overall_score={res['overall_score']}\n")

    if fail_on and res["overall_score"] < min_sc:
        print(f"::error::Overall readiness score ({res['overall_score']}/100) is below min_score ({min_sc}).")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
