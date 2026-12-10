# Cloudflare DMARC reports

A Cloudflare Email Worker that collects DMARC aggregate (RUA) reports for a domain **and all of its subdomains** in one place.

Cloudflare's built-in DMARC Management only reads the apex domain's record. If your subdomains publish their own `_dmarc` records (many sending providers require one), their reports never show up there. This Worker receives every report through Email Routing, so one address can collect them all, whichever `_dmarc` record they came from.

What it does with each report email:

1. Saves the raw message to **R2** (`raw/YYYY/MM/DD/<uuid>.eml`), so nothing is lost.
2. Unpacks gzip, zip or plain XML attachments (with a 20 MB size cap against compression bombs) and parses the aggregate report.
3. Drops reports for domains you don't own (`ALLOWED_DOMAINS`).
4. Looks up the reverse DNS of each sending IP and labels the provider (Amazon SES, SendGrid, Google, Mailgun and so on).
5. Stores the report and its records in **D1**, ignoring duplicates.
6. Serves a JSON summary to users authenticated by your Cloudflare Access application.

It never rejects mail, because a rejection would bounce back to the reporting provider.

## Setup

You need a domain on Cloudflare with [Email Routing](https://developers.cloudflare.com/email-routing/) turned on. The reporting address must be on a domain whose MX points at Cloudflare.

```sh
npm install
npx wrangler d1 create dmarc-reports            # copy database_id into wrangler.toml
npx wrangler r2 bucket create dmarc-reports-raw
npm run db:migrate
```

Edit `wrangler.toml`:

- `ALLOWED_DOMAINS`: your organizational domains, comma separated (for example `example.com`). Subdomains match automatically.
- `EXPECTED_POLICY_DOMAINS` optionally lists the exact policy domains to track, including those awaiting a first report. Coverage counts all stored reports and shows the last receipt in UTC. Observed domains also appear.
- To enable the summary, create a self-hosted Access application for a dedicated hostname, attach your allow policy, and set `ACCESS_AUD` to its application audience tag. Set `ACCESS_ISSUER` to the HTTPS origin of your Access team so the Worker can validate signed assertions from the hostname policy. Add the hostname as a Worker custom domain. Keep the account-specific Wrangler configuration outside version control.

Other optional vars: `FORWARD_TO` (forward every report email to a verified destination address as well) and `RESOLVE_SOURCES = "false"` (skip reverse DNS lookups).

Deploy, then route an address to it:

```sh
npm run deploy
```

In the Cloudflare dashboard, go to **Email > Email Routing > Routing rules**, create a custom address such as `dmarc@example.com`, and set the action to **Send to a Worker** with this Worker selected.

## DNS

Point the `rua` of **every** `_dmarc` record you want collected at that address. Keep each subdomain's own record if a sending provider requires it: only the `rua` needs to change.

```
_dmarc.example.com        TXT  "v=DMARC1; p=quarantine; sp=quarantine; rua=mailto:dmarc@example.com"
_dmarc.mail.example.com   TXT  "v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com"
_dmarc.news.example.com   TXT  "v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com"
```

When the reporting address is on the same organizational domain as the policy (as above), no extra records are needed. To collect reports for a *different* domain, that domain's reports need an [external destination authorization](https://www.rfc-editor.org/rfc/rfc7489#section-7.1) record on the receiving side:

```
other-domain.com._report._dmarc.example.com  TXT  "v=DMARC1;"
```

You can list more than one `rua` address (comma separated) while migrating from another tool. Remove the old address once reports show up here. Most providers send one report per day, so allow 24 to 48 hours.

## Querying

D1 has two tables: `reports` (one row per report, with `policy_domain`, the `_dmarc` record the receiver applied) and `records` (one row per sending IP and result, with `header_from`, `source_provider`, `dmarc_pass`, `dkim_aligned`, `spf_aligned` and `disposition`).

```sh
npx wrangler d1 execute dmarc-reports --remote --command "
  SELECT r.policy_domain, rec.source_provider, SUM(rec.count) AS messages,
         ROUND(100.0 * SUM(rec.dmarc_pass * rec.count) / SUM(rec.count), 1) AS pass_pct
  FROM records rec JOIN reports r ON r.id = rec.report_pk
  WHERE r.date_end > unixepoch() - 30*86400
  GROUP BY 1, 2 ORDER BY 1, 3 DESC"
```

Open `https://<protected-host>/` and sign in through Cloudflare Access to view the dashboard. Select a reporting period to see message totals, alignment rates and sending sources by policy domain. Select a policy domain to browse received reports, inspect per-source authentication and policy results, or download the original email. The raw JSON is available at `/summary?days=30`.

## Limits

- Forensic (RUF) reports aren't parsed. Gmail and Microsoft don't send them anyway. They still land raw in R2 if you point `ruf` here.
- Email Routing accepts messages up to 25 MiB, which covers aggregate reports from large providers.
- Reverse DNS lookups go to `cloudflare-dns.com` over HTTPS, capped at 50 unique IPs per report.

## Development

```sh
npm test         # vitest, uses node:sqlite as a stand-in for D1
npm run typecheck
```

Inspired by [cloudflare/dmarc-email-worker](https://github.com/cloudflare/dmarc-email-worker). MIT licensed.
