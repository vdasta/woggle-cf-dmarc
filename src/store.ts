import type { AggregateReport } from "./types";
import { dmarcPass } from "./parse";

export interface SaveResult {
  /** False when the same report (reporter + report id + policy domain) was already stored. */
  isNew: boolean;
  /** True when the stored report was already exported to PostHog. */
  exported: boolean;
}

const REPORT_KEY = "org_name = ? AND report_id = ? AND policy_domain = ?";

/**
 * Saves a report and all of its records in one D1 batch (a single transaction),
 * so a failure never leaves a report header without its records.
 */
export async function saveReport(db: D1Database, report: AggregateReport, rawKey: string, receivedAt: number): Promise<SaveResult> {
  const key = [report.orgName, report.reportId, report.policy.domain];
  const existing = await db
    .prepare(`SELECT exported_at FROM reports WHERE ${REPORT_KEY}`)
    .bind(...key)
    .first<{ exported_at: number | null }>();
  if (existing) return { isNew: false, exported: existing.exported_at !== null };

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

  try {
    await db.batch([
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
      // All records go in as one JSON parameter: one statement however large the report.
      db
        .prepare(
          `INSERT INTO records (report_pk, ${cols.join(", ")})
           SELECT (SELECT id FROM reports WHERE ${REPORT_KEY}), ${cols.map((c) => `json_extract(value, '$.${c}')`).join(", ")}
           FROM json_each(?)`,
        )
        .bind(...key, JSON.stringify(records)),
    ]);
  } catch (err) {
    // Another delivery of the same report won the race.
    if (/UNIQUE constraint failed/i.test(String((err as Error).message))) return { isNew: false, exported: true };
    throw err;
  }
  return { isNew: true, exported: false };
}

export async function markExported(db: D1Database, report: AggregateReport, at: number): Promise<void> {
  await db
    .prepare(`UPDATE reports SET exported_at = ? WHERE ${REPORT_KEY}`)
    .bind(at, report.orgName, report.reportId, report.policy.domain)
    .run();
}

/** Rebuilds stored reports that still need a PostHog export (oldest first). */
export async function pendingExports(db: D1Database, since: number, limit = 20): Promise<AggregateReport[]> {
  const { results: reports } = await db
    .prepare(
      `SELECT id, org_name, org_email, report_id, date_begin, date_end, policy_domain, adkim, aspf, p, sp, pct
       FROM reports WHERE exported_at IS NULL AND received_at >= ? ORDER BY id LIMIT ?`,
    )
    .bind(since, limit)
    .all<Record<string, any>>();
  const out: AggregateReport[] = [];
  for (const r of reports) {
    const { results: recs } = await db
      .prepare("SELECT * FROM records WHERE report_pk = ? ORDER BY id")
      .bind(r.id)
      .all<Record<string, any>>();
    out.push({
      orgName: r.org_name,
      orgEmail: r.org_email ?? undefined,
      reportId: r.report_id,
      dateBegin: r.date_begin,
      dateEnd: r.date_end,
      policy: { domain: r.policy_domain, adkim: r.adkim ?? undefined, aspf: r.aspf ?? undefined, p: r.p ?? undefined, sp: r.sp ?? undefined, pct: r.pct ?? undefined },
      records: recs.map((x) => ({
        sourceIp: x.source_ip,
        sourceHost: x.source_host ?? undefined,
        sourceProvider: x.source_provider ?? undefined,
        count: x.count,
        disposition: x.disposition,
        dkim: x.dkim_aligned ? "pass" : "fail",
        spf: x.spf_aligned ? "pass" : "fail",
        headerFrom: x.header_from ?? "",
        envelopeFrom: x.envelope_from ?? undefined,
        envelopeTo: x.envelope_to ?? undefined,
        dkimResults: JSON.parse(x.dkim_results ?? "[]"),
        spfResults: JSON.parse(x.spf_results ?? "[]"),
        reasons: JSON.parse(x.reasons ?? "[]"),
      })),
    });
  }
  return out;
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
