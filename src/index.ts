import { hasAccess } from "./access";
import { domainCoverage, individualReport, reportList } from "./report-pages";
import { dashboard } from "./dashboard";
import { extractReports } from "./extract";
import { isAllowedDomain, parseAggregateReport, parseAllowedDomains } from "./parse";
import { providerForHost, resolveHosts } from "./sources";
import { saveReport, summarize } from "./store";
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
    if (saved) {
      result.stored.push({
        policyDomain: report.policy.domain,
        reportId: report.reportId,
        reporter: report.orgName,
        records: report.records.length,
      });
    } else {
      result.duplicates++;
    }
  }
  return result;
}

export async function handleFetch(request: Request, env: Env, ctx: Pick<ExecutionContext, "access">): Promise<Response> {
  const url = new URL(request.url);
  const detail = /^\/reports\/(\d+)(\/original)?$/.exec(url.pathname);
  if (request.method !== "GET" || !env.ACCESS_AUD || (!detail && !["/", "/summary", "/reports"].includes(url.pathname))) {
    return new Response("not found", { status: 404 });
  }
  if (!(await hasAccess(request, env, ctx))) return new Response("Access required", { status: 403 });
  const headers = { "Cache-Control": "private, no-store" };
  let body: string | Response;
  if (detail) {
    body = await individualReport(env, url, Number(detail[1]), Boolean(detail[2]));
  } else if (url.pathname === "/reports") {
    body = await reportList(env.DB, url);
  } else {
    const days = Math.min(Math.max(Number(url.searchParams.get("days") ?? 30) || 30, 1), 366);
    const rows = await summarize(env.DB, days);
    if (url.pathname === "/summary") return Response.json({ days, rows }, { headers });
    body = dashboard(rows, days, await domainCoverage(env));
  }
  if (body instanceof Response) return body;
  return new Response(body, { headers: {
    ...headers,
    "Content-Type": "text/html; charset=utf-8",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
  } });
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
} satisfies ExportedHandler<Env>;
