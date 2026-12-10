import { escapeHtml, page } from "./dashboard";
import { parseAllowedDomains } from "./parse";
import type { AuthResult, Env } from "./types";

interface Coverage { domain: string; count: number; latest: number | null }
interface Report {
  id: number; policy_domain: string; received_at: number; date_begin: number; date_end: number;
  org_name: string; org_email: string | null; report_id: string; raw_key: string | null;
  p: string | null; sp: string | null; pct: number | null; adkim: string | null; aspf: string | null;
}
interface RecordRow {
  source_ip: string; source_host: string | null; source_provider: string | null; count: number;
  header_from: string | null; disposition: string; dkim_aligned: number; spf_aligned: number;
  dmarc_pass: number; dkim_results: string | null; spf_results: string | null; reasons: string | null;
}

const fmt = new Intl.DateTimeFormat("en", {
  year: "numeric", month: "short", day: "numeric", hour: "numeric", minute: "2-digit", timeZone: "UTC",
});
function when(seconds: number): string {
  const date = new Date(seconds * 1000);
  return Number.isFinite(date.getTime()) ? fmt.format(date) + " UTC" : "Unknown";
}
function field(value: string | null): string {
  return escapeHtml(value || "Unreported");
}

export async function domainCoverage(env: Env): Promise<string> {
  const { results } = await env.DB.prepare(
    "SELECT policy_domain AS domain, COUNT(*) AS count, MAX(received_at) AS latest FROM reports GROUP BY policy_domain ORDER BY policy_domain"
  ).all<Coverage>();
  const entries = new Map<string, Coverage>();
  for (const name of parseAllowedDomains(env.EXPECTED_POLICY_DOMAINS || env.ALLOWED_DOMAINS)) {
    const domain = name.toLowerCase().replace(/\.$/, "");
    entries.set(domain, { domain, count: 0, latest: null });
  }
  for (const row of results) entries.set(row.domain, row);
  return `<section class="block"><h2>Report coverage</h2><div class="domain scroll"><table>
    <thead><tr><th>Policy domain</th><th>Reports · all time</th><th>Last received</th></tr></thead><tbody>
    ${Array.from(entries.values(), r => `<tr><th scope="row"><a href="/reports?domain=${encodeURIComponent(r.domain)}">${escapeHtml(r.domain)}</a></th>
    <td>${r.count}</td><td>${r.latest === null ? "Awaiting first report" : when(r.latest)}</td></tr>`).join("")}
    </tbody></table></div></section>`;
}

const PAGE_SIZE = 50;
function offset(url: URL): number {
  const n = Number(url.searchParams.get("offset"));
  return Number.isSafeInteger(n) && n >= 0 ? n : 0;
}
function nextPage(url: URL, length: number): string {
  if (length <= PAGE_SIZE) return "";
  const next = new URL(url);
  next.searchParams.set("offset", String(offset(url) + PAGE_SIZE));
  return `<p class="pager"><a href="${escapeHtml(next.pathname + next.search)}">Next 50 →</a></p>`;
}

export async function reportList(db: D1Database, url: URL): Promise<string> {
  const domain = url.searchParams.get("domain") ?? "";
  const { results } = await db.prepare(
    "SELECT id, org_name, report_id, received_at FROM reports WHERE policy_domain = ? ORDER BY received_at DESC, id DESC LIMIT ? OFFSET ?"
  ).bind(domain, PAGE_SIZE + 1, offset(url)).all<Report>();
  return page("Reports for " + domain, `<a class="back" href="/">← Dashboard</a><h1>${escapeHtml(domain)}</h1>
    <section class="block"><h2>Received reports</h2>${results.length ? `<div class="domain scroll"><table><thead><tr><th>Reporter</th><th>Report ID</th><th>Received</th></tr></thead><tbody>
    ${results.slice(0, PAGE_SIZE).map(r => `<tr><th scope="row"><a href="/reports/${r.id}">${escapeHtml(r.org_name)}</a></th><td>${escapeHtml(r.report_id)}</td><td>${when(r.received_at)}</td></tr>`).join("")}</tbody></table></div>` : '<p class="empty">No reports on this page.</p>'}
    ${nextPage(url, results.length)}</section>`);
}

function checks(raw: string | null, aligned: number): string {
  const results: AuthResult[] = JSON.parse(raw ?? "[]");
  return `<p>${aligned ? "Aligned" : "No aligned pass"}</p>` + (results.length ? results.map(r =>
    `<p>${field(r.domain)} · ${field(r.result)}${r.selector ? " · selector " + field(r.selector) : ""}${r.scope ? " · scope " + field(r.scope) : ""}</p>`
  ).join("") : "<p>Individual check results unavailable.</p>");
}

function sourceRecord(r: RecordRow): string {
  const reasons: {type: string; comment?: string}[] = JSON.parse(r.reasons ?? "[]");
  return `<article class="domain"><h3>${field(r.source_ip)} · ${r.count} messages</h3><div class="detail">
    <p>Provider: ${field(r.source_provider)} · Host: ${field(r.source_host)}</p><p>From domain: ${field(r.header_from)}</p>
    <p><strong>${r.dmarc_pass ? "DMARC passed" : "DMARC failed — neither DKIM nor SPF had an aligned pass"}</strong></p>
    <h4>DKIM</h4>${checks(r.dkim_results, r.dkim_aligned)}<h4>SPF</h4>${checks(r.spf_results, r.spf_aligned)}
    <h4>Receiver action</h4><p>Disposition: ${field(r.disposition)}</p>
    ${reasons.map(reason => `<p>Override: ${field(reason.type)}${reason.comment ? " · " + field(reason.comment) : ""}</p>`).join("")}</div></article>`;
}

export async function individualReport(env: Env, url: URL, id: number, original: boolean): Promise<string | Response> {
  const report = await env.DB.prepare("SELECT * FROM reports WHERE id = ?").bind(id).first<Report>();
  if (!report) return new Response("Report not found", { status: 404 });
  if (original) {
    const object = report.raw_key && await env.RAW.get(report.raw_key);
    if (!object) return new Response("Original email unavailable", { status: 404 });
    return new Response(object.body, { headers: {
      "Content-Type": "message/rfc822", "Content-Disposition": `attachment; filename="report-${id}.eml"`,
      "Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff",
    } });
  }
  const records = await env.DB.prepare("SELECT * FROM records WHERE report_pk = ? ORDER BY id LIMIT ? OFFSET ?")
    .bind(id, PAGE_SIZE + 1, offset(url)).all<RecordRow>();
  return page("Report from " + report.org_name, `<a class="back" href="/reports?domain=${encodeURIComponent(report.policy_domain)}">← ${field(report.policy_domain)} reports</a>
    <h1>${field(report.org_name)}</h1><div class="domain detail"><p>Report ID: ${field(report.report_id)}</p>
    <p>Period: ${when(report.date_begin)} – ${when(report.date_end)}</p><p>Received: ${when(report.received_at)}</p>
    ${report.raw_key ? `<a href="/reports/${id}/original">Download original email (.eml)</a>` : 'Original email unavailable'}</div>
    <section class="block"><h2>Reported policy</h2><div class="domain detail"><p>${field(report.policy_domain)} · Domain policy: ${field(report.p)} · Subdomain policy: ${field(report.sp)}</p>
    <p>Enforcement: ${report.pct === null ? "Unreported" : report.pct + "%"} · DKIM alignment mode: ${mode(report.adkim)} · SPF alignment mode: ${mode(report.aspf)}</p></div></section>
    <h2>Sending servers and authentication</h2>${records.results.slice(0, PAGE_SIZE).map(sourceRecord).join("") || '<p class="empty">No source records on this page.</p>'}
    ${nextPage(url, records.results.length)}`);
}

function mode(value: string | null): string {
  if (value === "r") return "Relaxed";
  if (value === "s") return "Strict";
  return field(value);
}
