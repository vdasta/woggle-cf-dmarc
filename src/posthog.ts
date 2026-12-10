import type { AggregateReport } from "./types";
import { dmarcPass } from "./parse";

export const POSTHOG_EVENT = "dmarc_report.record";
export const POSTHOG_DISTINCT_ID = "system:dmarc-reports";

/** Deterministic UUID (SHA-256 based, version bits set to 8) so re-sent events dedupe in PostHog. */
export async function eventUuid(...parts: (string | number)[]): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(parts.join("\u0000"))));
  const b = digest.slice(0, 16);
  b[6] = (b[6] & 0x0f) | 0x80;
  b[8] = (b[8] & 0x3f) | 0x80;
  const hex = [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/** Builds one PostHog event per report record. Each event carries the record's message count. */
export async function toPostHogEvents(report: AggregateReport) {
  return Promise.all(report.records.map(async (r, i) => ({
    uuid: await eventUuid(report.orgName, report.reportId, report.policy.domain, i),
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
  })));
}

export async function sendToPostHog(
  report: AggregateReport,
  opts: { host: string; apiKey: string; fetch?: typeof fetch },
): Promise<void> {
  const events = await toPostHogEvents(report);
  if (events.length === 0) return;
  const res = await (opts.fetch ?? fetch)(`${opts.host.replace(/\/$/, "")}/batch/`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ api_key: opts.apiKey, historical_migration: false, batch: events }),
  });
  if (!res.ok) throw new Error(`PostHog batch failed: ${res.status} ${await res.text()}`);
}
