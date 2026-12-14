# Domain Email Health Checker — MX, SPF, DMARC, DKIM in Bulk

Check the email authentication setup of **hundreds of domains in one run**. For every domain you get MX, SPF, DMARC, DKIM, MTA-STS and TLS-RPT records, a **0–100 health score**, and a plain-English list of what's wrong.

Built for **cold-email agencies, lead-enrichment pipelines, and deliverability audits** — anywhere you need to know, at scale, whether a domain can send and receive mail safely and whether it can be spoofed.

## What it checks

| Check | Why it matters |
|---|---|
| **MX records** | Can the domain receive email at all? Which provider hosts it? |
| **SPF** | Who is allowed to send as this domain? Flags softfail (`~all`), missing terminator, and the 10-DNS-lookup limit that silently breaks SPF |
| **DMARC** | Policy (`none` / `quarantine` / `reject`), reporting address, `pct` coverage |
| **DKIM** | Probes common selectors (Google, Microsoft, SendGrid, Mailchimp…) or your custom selectors |
| **MTA-STS / TLS-RPT** | Transport-security posture for inbound mail |

## Input

```json
{
  "domains": ["google.com", "user@company.com", "https://startup.io"],
  "dkimSelectors": [],
  "concurrency": 10,
  "timeoutMs": 5000
}
```

Emails and URLs are normalized automatically. Duplicates are removed.

## Output (one dataset item per domain)

```json
{
  "domain": "google.com",
  "score": 100,
  "grade": "A",
  "canReceiveEmail": true,
  "mx": [{ "exchange": "smtp.google.com", "priority": 10 }],
  "spf": { "record": "v=spf1 include:_spf.google.com ~all", "allQualifier": "~", "dnsLookupCount": 1 },
  "dmarc": { "policy": "reject", "pct": 100, "rua": "mailto:..." },
  "dkim": { "selectorsChecked": ["google", "default"], "found": [{ "selector": "google" }] },
  "issues": []
}
```

Export to CSV / Excel / JSON, or pipe the dataset into your CRM, Clay, Make, n8n, or Zapier workflow via the Apify API.

## Pricing

Pay per domain checked — no subscriptions, no per-seat fees. Checking 1,000 domains costs about the price of a coffee, versus manual MXToolbox lookups or a dedicated deliverability platform.

## Notes & limitations

- Uses public DNS only — no login, no scraping of private data.
- DKIM can only be found for selectors you probe; a domain with a custom selector may show "not found" even though DKIM exists. Add custom selectors in the input.
- Scores reflect record configuration, not sender reputation or inbox placement.
