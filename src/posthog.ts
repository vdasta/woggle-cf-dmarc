import type { AggregateReport } from "./types";
import { dmarcPass } from "./parse";

export const POSTHOG_EVENT = "dmarc_report.record";
export const POSTHOG_DISTINCT_ID = "system:dmarc-reports";

/** Builds one PostHog event per report record. Each event carries the record's message count. */
export function toPostHogEvents(report: AggregateReport) {
  return report.records.map((r, i) => ({
    event: POSTHOG_EVENT,
    distinct_id: POSTHOG_DISTINCT_ID,
    timestamp: new Date(report.dateEnd * 1000).toISOString(),
    properties: {
      $process_person_profile: false,
      reporter: report.orgName,
      report_id: report.reportId,
      policy_domain: report.policy.domain,
      policy: report.policy.p,
      subdomain_policy: report.policy.sp,
      header_from: r.headerFrom,
      envelope_from: r.envelopeFrom,
      source_ip: r.sourceIp,
      source_host: r.sourceHost,
      source_provider: r.sourceProvider,
      message_count: r.count,
      disposition: r.disposition,
      dmarc_pass: dmarcPass(r),
      dkim_aligned: r.dkim === "pass",
      spf_aligned: r.spf === "pass",
      dkim_domains: r.dkimResults.map((d) => `${d.domain}:${d.result}`).join(","),
      spf_domains: r.spfResults.map((s) => `${s.domain}:${s.result}`).join(","),
      record_index: i,
      date_begin: new Date(report.dateBegin * 1000).toISOString(),
    },
  }));
}

export async function sendToPostHog(
  report: AggregateReport,
  opts: { host: string; apiKey: string; fetch?: typeof fetch },
): Promise<void> {
  const events = toPostHogEvents(report);
  if (events.length === 0) return;
  const res = await (opts.fetch ?? fetch)(`${opts.host.replace(/\/$/, "")}/batch/`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ api_key: opts.apiKey, historical_migration: false, batch: events }),
  });
  if (!res.ok) throw new Error(`PostHog batch failed: ${res.status} ${await res.text()}`);
}
