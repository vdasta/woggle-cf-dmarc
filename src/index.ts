import { extractReports } from "./extract";
import { isAllowedDomain, parseAggregateReport, parseAllowedDomains } from "./parse";
import { sendToPostHog } from "./posthog";
import { providerForHost, resolveHosts } from "./sources";
import { markExported, pendingExports, saveReport, summarize } from "./store";
import type { AggregateReport, Env } from "./types";

export interface ProcessResult {
  rawKey: string;
  stored: { policyDomain: string; reportId: string; reporter: string; records: number }[];
  duplicates: number;
  skipped: string[];
  errors: string[];
}

interface Deps {
  fetch?: typeof fetch;
  now?: () => Date;
  id?: () => string;
}

async function enrichSources(report: AggregateReport, doFetch: typeof fetch | undefined): Promise<void> {
  const hosts = await resolveHosts(
    report.records.map((r) => r.sourceIp),
    { fetch: doFetch },
  );
  for (const r of report.records) {
    r.sourceHost = hosts.get(r.sourceIp);
    r.sourceProvider = providerForHost(r.sourceHost);
  }
}

/** Stores the raw message, parses every report it carries, and saves new ones. */
export async function processEmail(raw: ArrayBuffer, env: Env, deps: Deps = {}): Promise<ProcessResult> {
  const now = (deps.now ?? (() => new Date()))();
  const id = (deps.id ?? (() => crypto.randomUUID()))();
  const day = now.toISOString().slice(0, 10).replaceAll("-", "/");
  const rawKey = `raw/${day}/${id}.eml`;
  await env.RAW.put(rawKey, raw, { httpMetadata: { contentType: "message/rfc822" } });

  const allowed = parseAllowedDomains(env.ALLOWED_DOMAINS);
  const result: ProcessResult = { rawKey, stored: [], duplicates: 0, skipped: [], errors: [] };

  let extracted;
  try {
    extracted = await extractReports(raw);
  } catch (err) {
    result.errors.push(`could not read message: ${(err as Error).message}`);
    return result;
  }
  if (extracted.reports.length === 0) {
    result.skipped.push(`no DMARC report found (subject: ${extracted.subject ?? "none"})`);
  }

  for (const doc of extracted.reports) {
    let report: AggregateReport;
    try {
      report = parseAggregateReport(doc.xml);
    } catch (err) {
      result.errors.push(`${doc.filename}: ${(err as Error).message}`);
      continue;
    }
    if (allowed.length > 0 && !isAllowedDomain(report.policy.domain, allowed)) {
      result.skipped.push(`${doc.filename}: policy domain ${report.policy.domain} is not in ALLOWED_DOMAINS`);
      continue;
    }
    if (env.RESOLVE_SOURCES !== "false") await enrichSources(report, deps.fetch);

    const saved = await saveReport(env.DB, report, rawKey, Math.floor(now.getTime() / 1000));
    if (saved.isNew) {
      result.stored.push({
        policyDomain: report.policy.domain,
        reportId: report.reportId,
        reporter: report.orgName,
        records: report.records.length,
      });
    } else {
      result.duplicates++;
    }
    // Export new reports, and retry ones whose earlier export failed. Event uuids are
    // deterministic, so PostHog drops any event it already has.
    if (env.POSTHOG_API_KEY && !saved.exported) {
      try {
        await sendToPostHog(report, {
          host: env.POSTHOG_HOST || "https://us.i.posthog.com",
          apiKey: env.POSTHOG_API_KEY,
          fetch: deps.fetch,
        });
        await markExported(env.DB, report, Math.floor(now.getTime() / 1000));
      } catch (err) {
        result.errors.push(`PostHog export failed for ${report.reportId}: ${(err as Error).message}`);
      }
    }
  }
  return result;
}

/**
 * Re-sends reports whose PostHog export failed. Reporters rarely redeliver, so this
 * runs on a cron. Event uuids are deterministic, so PostHog drops anything it already has.
 */
export async function retryExports(env: Env, deps: Deps = {}): Promise<{ exported: number; failed: number }> {
  if (!env.POSTHOG_API_KEY) return { exported: 0, failed: 0 };
  const now = (deps.now ?? (() => new Date()))();
  const nowSec = Math.floor(now.getTime() / 1000);
  let exported = 0;
  let failed = 0;
  for (const report of await pendingExports(env.DB, nowSec - 14 * 86400)) {
    try {
      await sendToPostHog(report, { host: env.POSTHOG_HOST || "https://us.i.posthog.com", apiKey: env.POSTHOG_API_KEY, fetch: deps.fetch });
      await markExported(env.DB, report, nowSec);
      exported++;
    } catch (err) {
      failed++;
      console.warn(JSON.stringify({ event: "dmarc_export_retry_failed", reportId: report.reportId, error: (err as Error).message }));
      break; // PostHog is likely still down; try again on the next run.
    }
  }
  return { exported, failed };
}

function timingSafeEqual(a: string, b: string): boolean {
  const enc = new TextEncoder();
  const x = enc.encode(a);
  const y = enc.encode(b);
  if (x.length !== y.length) return false;
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}

export async function handleFetch(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);
  if (request.method === "GET" && url.pathname === "/summary" && env.SUMMARY_TOKEN) {
    const auth = request.headers.get("authorization") ?? "";
    if (!timingSafeEqual(auth, `Bearer ${env.SUMMARY_TOKEN}`)) {
      return new Response("unauthorized", { status: 401 });
    }
    const days = Math.min(Math.max(Number(url.searchParams.get("days") ?? 30) || 30, 1), 366);
    return Response.json({ days, rows: await summarize(env.DB, days) });
  }
  return new Response("not found", { status: 404 });
}

export default {
  async email(message: ForwardableEmailMessage, env: Env, _ctx: ExecutionContext): Promise<void> {
    const raw = await new Response(message.raw).arrayBuffer();
    const result = await processEmail(raw, env);
    console.log(JSON.stringify({ event: "dmarc_email_processed", from: message.from, ...result }));
    if (env.FORWARD_TO) await message.forward(env.FORWARD_TO);
    // Never reject: a rejection bounces back to the reporting provider.
  },
  fetch: handleFetch,
  async scheduled(_event: ScheduledController, env: Env, _ctx: ExecutionContext): Promise<void> {
    const result = await retryExports(env);
    if (result.exported || result.failed) console.log(JSON.stringify({ event: "dmarc_export_retry", ...result }));
  },
} satisfies ExportedHandler<Env>;
