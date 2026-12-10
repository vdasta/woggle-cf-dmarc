import type { AggregateReport } from "./types";
import { dmarcPass } from "./parse";

const REPORT_KEY = "org_name = ? AND report_id = ? AND policy_domain = ?";

/**
 * Saves a report and all of its records in one D1 batch (a single transaction),
 * so a failure never leaves a report header without its records.
 */
export async function saveReport(db: D1Database, report: AggregateReport, rawKey: string, receivedAt: number): Promise<boolean> {
  const key = [report.orgName, report.reportId, report.policy.domain];
  const existing = await db
    .prepare(`SELECT id FROM reports WHERE ${REPORT_KEY}`)
    .bind(...key)
    .first();
  if (existing) return false;

  const records = report.records.map((r) => ({
    source_ip: r.sourceIp,
    source_host: r.sourceHost ?? null,
    source_provider: r.sourceProvider ?? null,
    count: r.count,
    disposition: r.disposition,
    dkim_aligned: r.dkim === "pass" ? 1 : 0,
    spf_aligned: r.spf === "pass" ? 1 : 0,
    dmarc_pass: dmarcPass(r) ? 1 : 0,
    header_from: r.headerFrom || null,
    envelope_from: r.envelopeFrom ?? null,
    envelope_to: r.envelopeTo ?? null,
    dkim_results: JSON.stringify(r.dkimResults),
    spf_results: JSON.stringify(r.spfResults),
    reasons: JSON.stringify(r.reasons),
  }));
  const cols = Object.keys(records[0] ?? { source_ip: null });

  const insertRecords = db.prepare(
    `INSERT INTO records (report_pk, ${cols.join(", ")})
     SELECT (SELECT id FROM reports WHERE ${REPORT_KEY}), ${cols.map((c) => `json_extract(value, '$.${c}')`).join(", ")}
     FROM json_each(?)`,
  );
  const statements = [
    db
      .prepare(
        `INSERT INTO reports (org_name, org_email, report_id, date_begin, date_end, policy_domain, adkim, aspf, p, sp, pct, raw_key, received_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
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
      ),
  ];
  // D1 limits each bound string to 2,000,000 UTF-8 bytes, including JSON delimiters.
  const encoder = new TextEncoder();
  const limit = 2_000_000;
  let chunk: string[] = [];
  let bytes = 2;
  for (const record of records) {
    const json = JSON.stringify(record);
    const size = encoder.encode(json).length;
    if (size + 2 > limit) throw new Error("DMARC record exceeds D1's string limit");
    if (bytes + size + Number(chunk.length > 0) > limit) {
      statements.push(insertRecords.bind(...key, `[${chunk.join(",")}]`));
      chunk = [];
      bytes = 2;
    }
    bytes += size + Number(chunk.length > 0);
    chunk.push(json);
  }
  if (chunk.length) statements.push(insertRecords.bind(...key, `[${chunk.join(",")}]`));
  try {
    await db.batch(statements);
  } catch (err) {
    // Another delivery of the same report won the race.
    if (/UNIQUE constraint failed/i.test(String((err as Error).message))) return false;
    throw err;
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
