# 🛡️ AI Search (GEO), EU WCAG & DMARC Security Audit — GitHub Action

Zero-dependency (~2s execution) CI/CD GitHub Action that audits your production or preview deployment for:
1. **ChatGPT, Perplexity & Claude Visibility (`GEO`)**: `/llms.txt`, `OAI-SearchBot` / `PerplexityBot` permissions in `/robots.txt`, and `Schema.org` JSON-LD markup.
2. **EU Accessibility Act (`EAA / WCAG 2.1 AA`) & Web Hygiene**: `<html lang>`, image `alt` coverage, `<main>` landmarks, Privacy/GDPR links, and `HSTS`.
3. **Email Anti-Spam DNS (`SPF & DMARC`)**: Google Public DNS-over-HTTPS checks for `v=spf1` conflicts and `_dmarc` anti-spoofing enforcement.

## Quick Usage (`.github/workflows/ai-geo-audit.yml`)

```yaml
name: AI Search GEO & Compliance Audit
on:
  schedule:
    - cron: "0 8 * * 1"
  workflow_dispatch:

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - name: Run AI Search GEO, WCAG & DMARC Audit
        uses: web-ai-demos/ai-geo-dmarc-audit-action@v1
        with:
          url: "https://yourcompany.com"
          min_score: "70"
          fail_on_threshold: "false"
```

---

## 🚀 Cum o publici GRATUIT ($0) în `GitHub Marketplace` în 60 de secunde (de pe MacBook)
1. Pe GitHub (de ex. sub organizația/contul `web-ai-demos`), creează un repository public nou numit **`ai-geo-dmarc-audit-action`** și urcă cele 3 fișiere din acest folder (`action.yml`, `audit_action.py`, `README.md`) direct în rădăcina repo-ului.
2. GitHub va afișa automat sus un banner verde: ***"Publish this Action to the GitHub Marketplace"*** → apasă **Draft a release**.
3. Bifează **Publish this Action to the GitHub Marketplace**, alege categoria `Code quality` + `Security`, pune tag-ul **`v1.0.0`** (și `v1`) și apasă **Publish release**!

## Free Tools & Commercial Packs
- 🛠 **Free Browser Generators (`llms.txt`, `e-Factura`, `Live DMARC`):** https://web-ai-demos.github.io/demos/
- 🤖 **AI Business Ops Toolkit (Python + 3 `n8n` Workflows — $39):** https://acghitza.gumroad.com/l/spumze
- ⚡ **Done-For-You GEO, WCAG/EAA & DMARC Setup (€199):** https://buy.stripe.com/eVqcMY3ribYA98Md0Y1RC01
