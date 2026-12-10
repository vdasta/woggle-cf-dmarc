-- One row per aggregate report (deduplicated on reporter + report id + policy domain).
CREATE TABLE reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  org_name TEXT NOT NULL,
  org_email TEXT,
  report_id TEXT NOT NULL,
  date_begin INTEGER NOT NULL,
  date_end INTEGER NOT NULL,
  policy_domain TEXT NOT NULL,
  adkim TEXT,
  aspf TEXT,
  p TEXT,
  sp TEXT,
  pct INTEGER,
  raw_key TEXT,
  received_at INTEGER NOT NULL,
  -- Set once the report's records were sent to PostHog; NULL means not exported (yet).
  exported_at INTEGER,
  UNIQUE (org_name, report_id, policy_domain)
);

-- One row per <record> (source IP + auth result combination) in a report.
CREATE TABLE records (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  report_pk INTEGER NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
  source_ip TEXT NOT NULL,
  source_host TEXT,
  source_provider TEXT,
  count INTEGER NOT NULL,
  disposition TEXT,
  dkim_aligned INTEGER NOT NULL,
  spf_aligned INTEGER NOT NULL,
  dmarc_pass INTEGER NOT NULL,
  header_from TEXT,
  envelope_from TEXT,
  envelope_to TEXT,
  dkim_results TEXT,
  spf_results TEXT,
  reasons TEXT
);

CREATE INDEX idx_reports_policy_domain_date ON reports (policy_domain, date_end);
CREATE INDEX idx_records_report ON records (report_pk);
CREATE INDEX idx_records_header_from ON records (header_from);
