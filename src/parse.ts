import { XMLParser } from "fast-xml-parser";
import type { AggregateReport, AuthResult, ReportRecord } from "./types";

const parser = new XMLParser({
  ignoreAttributes: true,
  parseTagValue: false,
  trimValues: true,
  // Elements that may repeat; always return arrays for them.
  isArray: (name) => ["record", "dkim", "spf", "reason", "error"].includes(name),
  processEntities: false,
});

type Node = Record<string, any>;

function str(v: unknown): string | undefined {
  if (v === undefined || v === null || v === "") return undefined;
  return String(v).trim();
}

function num(v: unknown, fallback = 0): number {
  const n = Number(v);
  return Number.isFinite(n) ? n : fallback;
}

function lower(v: unknown): string | undefined {
  return str(v)?.toLowerCase();
}

function authList(nodes: unknown): AuthResult[] {
  if (!Array.isArray(nodes)) return [];
  return nodes
    .filter((n): n is Node => typeof n === "object" && n !== null)
    .map((n) => ({
      domain: lower(n.domain) ?? "",
      result: lower(n.result) ?? "none",
      ...(str(n.selector) ? { selector: str(n.selector) } : {}),
      ...(str(n.scope) ? { scope: lower(n.scope) } : {}),
    }));
}

function parseRecord(r: Node): ReportRecord | null {
  const row = r.row ?? {};
  const pe = row.policy_evaluated ?? {};
  const ids = r.identifiers ?? {};
  const auth = r.auth_results ?? {};
  const sourceIp = str(row.source_ip);
  if (!sourceIp) return null;
  const reasons = Array.isArray(pe.reason)
    ? pe.reason.map((x: Node) => ({ type: lower(x.type) ?? "other", ...(str(x.comment) ? { comment: str(x.comment) } : {}) }))
    : [];
  return {
    sourceIp,
    count: num(row.count),
    disposition: lower(pe.disposition) ?? "none",
    dkim: lower(pe.dkim) ?? "fail",
    spf: lower(pe.spf) ?? "fail",
    reasons,
    headerFrom: lower(ids.header_from) ?? "",
    envelopeFrom: lower(ids.envelope_from),
    envelopeTo: lower(ids.envelope_to),
    dkimResults: authList(auth.dkim),
    spfResults: authList(auth.spf),
  };
}

/** Parses one DMARC aggregate (RUA) XML document. Throws if it isn't one. */
export function parseAggregateReport(xml: string): AggregateReport {
  const doc = parser.parse(xml) as Node;
  const fb = doc.feedback;
  if (!fb || typeof fb !== "object") throw new Error("not a DMARC aggregate report: missing <feedback>");
  const meta = fb.report_metadata ?? {};
  const pp = fb.policy_published ?? {};
  const range = meta.date_range ?? {};
  const orgName = str(meta.org_name);
  const reportId = str(meta.report_id);
  const domain = lower(pp.domain);
  if (!orgName || !reportId || !domain) throw new Error("DMARC report missing org_name, report_id or policy domain");
  const records = (Array.isArray(fb.record) ? fb.record : [])
    .map(parseRecord)
    .filter((r: ReportRecord | null): r is ReportRecord => r !== null);
  return {
    orgName,
    orgEmail: str(meta.email),
    reportId,
    dateBegin: num(range.begin),
    dateEnd: num(range.end),
    policy: {
      domain,
      adkim: lower(pp.adkim),
      aspf: lower(pp.aspf),
      p: lower(pp.p),
      sp: lower(pp.sp),
      pct: pp.pct === undefined ? undefined : num(pp.pct, 100),
    },
    records,
  };
}

/** True when `domain` equals one of `allowed` or is a subdomain of it. */
export function isAllowedDomain(domain: string, allowed: string[]): boolean {
  const d = domain.toLowerCase().replace(/\.$/, "");
  return allowed.some((a) => {
    const base = a.trim().toLowerCase().replace(/\.$/, "");
    return base !== "" && (d === base || d.endsWith(`.${base}`));
  });
}

export function parseAllowedDomains(value: string | undefined): string[] {
  return (value ?? "").split(",").map((s) => s.trim()).filter(Boolean);
}

export function dmarcPass(r: Pick<ReportRecord, "dkim" | "spf">): boolean {
  return r.dkim === "pass" || r.spf === "pass";
}
