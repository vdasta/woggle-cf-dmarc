import type { AggregateReport } from "./types";
import { dmarcPass } from "./parse";

/**
 * Saves a report and its records. Returns false when the same report
 * (reporter + report id + policy domain) was already stored.
 */
export async function saveReport(db: D1Database, report: AggregateReport, rawKey: string, receivedAt: number): Promise<boolean> {
  const inserted = await db
    .prepare(
      `INSERT INTO reports (org_name, org_email, report_id, date_begin, date_end, policy_domain, adkim, aspf, p, sp, pct, raw_key, received_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT (org_name, report_id, policy_domain) DO NOTHING
       RETURNING id`,
    )
    .bind(
      report.orgName,
      report.orgEmail ?? null,
      report.reportId,
      report.dateBegin,
      report.dateEnd,
      report.policy.domain,
      report.policy.adkim ?? null,
      report.policy.aspf ?? null,
      report.policy.p ?? null,
      report.policy.sp ?? null,
      report.policy.pct ?? null,
      rawKey,
      receivedAt,
    )
    .first<{ id: number }>();
  if (!inserted) return false;

  const stmt = db.prepare(
    `INSERT INTO records (report_pk, source_ip, source_host, source_provider, count, disposition, dkim_aligned, spf_aligned, dmarc_pass,
       header_from, envelope_from, envelope_to, dkim_results, spf_results, reasons)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  );
  const rows = report.records.map((r) =>
    stmt.bind(
      inserted.id,
      r.sourceIp,
      r.sourceHost ?? null,
      r.sourceProvider ?? null,
      r.count,
      r.disposition,
      r.dkim === "pass" ? 1 : 0,
      r.spf === "pass" ? 1 : 0,
      dmarcPass(r) ? 1 : 0,
      r.headerFrom || null,
      r.envelopeFrom ?? null,
      r.envelopeTo ?? null,
      JSON.stringify(r.dkimResults),
      JSON.stringify(r.spfResults),
      JSON.stringify(r.reasons),
    ),
  );
  // D1 batches run as a single transaction; chunk to stay under statement limits.
  for (let i = 0; i < rows.length; i += 50) {
    await db.batch(rows.slice(i, i + 50));
  }
  return true;
}

export interface SummaryRow {
  policy_domain: string;
  header_from: string | null;
  source_provider: string | null;
  messages: number;
  dmarc_pass: number;
  dkim_aligned: number;
  spf_aligned: number;
  quarantined: number;
  rejected: number;
}

/** Message counts per policy domain, From domain and sending provider over the last `days`. */
export async function summarize(db: D1Database, days: number): Promise<SummaryRow[]> {
  const since = Math.floor(Date.now() / 1000) - days * 86400;
  const { results } = await db
    .prepare(
      `SELECT r.policy_domain,
              rec.header_from,
              COALESCE(rec.source_provider, rec.source_ip) AS source_provider,
              SUM(rec.count) AS messages,
              SUM(CASE WHEN rec.dmarc_pass = 1 THEN rec.count ELSE 0 END) AS dmarc_pass,
              SUM(CASE WHEN rec.dkim_aligned = 1 THEN rec.count ELSE 0 END) AS dkim_aligned,
              SUM(CASE WHEN rec.spf_aligned = 1 THEN rec.count ELSE 0 END) AS spf_aligned,
              SUM(CASE WHEN rec.disposition = 'quarantine' THEN rec.count ELSE 0 END) AS quarantined,
              SUM(CASE WHEN rec.disposition = 'reject' THEN rec.count ELSE 0 END) AS rejected
       FROM records rec JOIN reports r ON r.id = rec.report_pk
       WHERE r.date_end >= ?
       GROUP BY r.policy_domain, rec.header_from, COALESCE(rec.source_provider, rec.source_ip)
       ORDER BY r.policy_domain, messages DESC`,
    )
    .bind(since)
    .all<SummaryRow>();
  return results;
}
