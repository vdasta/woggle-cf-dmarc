import { describe, expect, it } from "vitest";
import { handleFetch, processEmail } from "../src/index";
import { parseAggregateReport } from "../src/parse";
import { saveReport, summarize } from "../src/store";
import type { Env } from "../src/types";
import { createTestD1, createTestR2 } from "./d1";
import { fixture, gz, mimeWithAttachment } from "./helpers";

function setup(overrides: Partial<Env> = {}) {
  const fetchMock = (async (url: string) => {
    if (url.startsWith("https://cloudflare-dns.com/")) {
      const data = url.includes("10.1.240.54") ? "a10-1.smtp-out.amazonses.com." : undefined;
      return Response.json(data ? { Answer: [{ type: 12, data }] } : {});
    }
    throw new Error(`unexpected fetch ${url}`);
  }) as unknown as typeof fetch;
  const env: Env = {
    DB: createTestD1(),
    RAW: createTestR2(),
    ALLOWED_DOMAINS: "example.com",
    ACCESS_AUD: "summary-app",
    ...overrides,
  };
  const deps = { fetch: fetchMock, now: () => new Date("2026-12-10T12:00:00Z"), id: () => "msg-1" };
  return { env, deps };
}

const googleMail = () => mimeWithAttachment("r.xml.gz", "application/gzip", gz(fixture("google.xml")));

describe("processEmail", () => {
  it("stores the raw email, the report and its records", async () => {
    const { env, deps } = setup();
    const res = await processEmail(googleMail(), env, deps);
    expect(res.errors).toEqual([]);
    expect(res.rawKey).toBe("raw/2026/12/10/msg-1.eml");
    expect((env.RAW as any).objects.has(res.rawKey)).toBe(true);
    expect(res.stored).toEqual([{ policyDomain: "mail.example.com", reportId: "1234567890123456789", reporter: "google.com", records: 2 }]);

    const rows = await summarize(env.DB, 30_000);
    expect(rows).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ policy_domain: "mail.example.com", source_provider: "Amazon SES", messages: 42, dmarc_pass: 42 }),
        expect.objectContaining({ policy_domain: "mail.example.com", source_provider: "203.0.113.9", messages: 3, quarantined: 3 }),
      ]),
    );
  });

  it("ignores a report it has already stored", async () => {
    const { env, deps } = setup();
    await processEmail(googleMail(), env, deps);
    const again = await processEmail(googleMail(), env, deps);
    expect(again.stored).toEqual([]);
    expect(again.duplicates).toBe(1);
  });

  it("stores all records when their combined UTF-8 size exceeds D1's string limit", async () => {
    const { env } = setup();
    const report = parseAggregateReport(fixture("google.xml"));
    const record = { ...report.records[0], reasons: [{ type: "other", comment: "é".repeat(25_000) }] };
    report.records = Array(48).fill(record);
    expect(await saveReport(env.DB, report, "raw/test.eml", 0)).toBe(true);
    expect(await env.DB.prepare("SELECT COUNT(*) AS n FROM records").first()).toEqual({ n: 48 });
  });

  it("stores nothing when saving the records fails, so a redelivery can store the full report", async () => {
    const { env, deps } = setup();
    const realDb = env.DB;
    let fail = true;
    env.DB = new Proxy(realDb, {
      get(target, prop) {
        if (prop === "batch" && fail) {
          return async (stmts: D1PreparedStatement[]) => {
            fail = false;
            return target.batch([...stmts, target.prepare("INSERT INTO no_such_table VALUES (1)")]);
          };
        }
        return (target as any)[prop];
      },
    });
    await expect(processEmail(googleMail(), env, deps)).rejects.toThrow();
    expect(await summarize(realDb, 30_000)).toEqual([]);

    const retry = await processEmail(googleMail(), env, deps);
    expect(retry.stored).toHaveLength(1);
    const rows = await summarize(realDb, 30_000);
    expect(rows.reduce((n, r) => n + r.messages, 0)).toBe(45);
  });

  it("skips reports for domains outside ALLOWED_DOMAINS", async () => {
    const { env, deps } = setup({ ALLOWED_DOMAINS: "outside.test" });
    const res = await processEmail(googleMail(), env, deps);
    expect(res.stored).toEqual([]);
    expect(res.skipped[0]).toMatch(/not in ALLOWED_DOMAINS/);
  });

  it("works without reverse DNS", async () => {
    const { env, deps } = setup({ RESOLVE_SOURCES: "false" });
    const res = await processEmail(googleMail(), env, { ...deps, fetch: (() => { throw new Error("no network"); }) as any });
    expect(res.errors).toEqual([]);
    expect(res.stored).toHaveLength(1);
  });
});

describe("GET /summary", () => {
  const request = new Request("https://example.com/summary?days=7");
  const context = (aud: string) => ({ access: { aud, getIdentity: async () => undefined } });

  it("requires the configured Access application", async () => {
    const { env } = setup();
    expect((await handleFetch(request, env, {})).status).toBe(403);
    expect((await handleFetch(request, env, context("other"))).status).toBe(403);
    const ok = await handleFetch(request, env, context("summary-app"));
    expect(await ok.json()).toEqual({ days: 7, rows: [] });
  });

  it("protects the dashboard and renders report labels as plain text", async () => {
    const { env } = setup();
    const root = new Request("https://example.com/");
    expect((await handleFetch(root, env, {})).status).toBe(403);
    const report = parseAggregateReport(fixture("google.xml"));
    report.dateEnd = Math.floor(Date.now() / 1000);
    report.records[0].sourceProvider = "<provider>";
    await saveReport(env.DB, report, "raw/test.eml", report.dateEnd);
    const page = await handleFetch(root, env, context("summary-app"));
    expect(page.headers.get("content-type")).toContain("text/html");
    const html = await page.text();
    expect(html).toContain("&lt;provider&gt;");
    expect(html).toContain("93.3%");
  });

  it("shows waiting domains and links received reports to their evidence and archived email", async () => {
    const { env, deps } = setup({ EXPECTED_POLICY_DOMAINS: "mail.example.com,news.example.com" });
    const mail = googleMail();
    await processEmail(mail, env, deps);
    const get = (path: string) => handleFetch(new Request("https://example.com" + path), env, context("summary-app"));
    const home = await (await get("/")).text();
    expect(home).toContain("news.example.com");
    expect(home).toContain("Awaiting first report");
    expect(home).toContain("/reports?domain=mail.example.com");
    expect(await (await get("/reports?domain=mail.example.com")).text()).toContain('href="/reports/1"');
    const detail = await (await get("/reports/1")).text();
    for (const evidence of ["54.240.1.10", "smtp-out.amazonses.com", "abc123", "softfail", "quarantine", "looks forwarded"]) {
      expect(detail).toContain(evidence);
    }
    const original = await get("/reports/1/original");
    expect(original.headers.get("Content-Disposition")).toContain("attachment");
    expect(new Uint8Array(await original.arrayBuffer())).toEqual(new Uint8Array(mail));
    for (const path of ["/reports", "/reports/1", "/reports/1/original"]) {
      expect((await handleFetch(new Request("https://example.com" + path), env, {})).status).toBe(403);
    }
    expect((await get("/reports/2/original")).status).toBe(404);
  });

  it("is disabled without an Access audience", async () => {
    const { env } = setup({ ACCESS_AUD: undefined });
    expect((await handleFetch(request, env, {})).status).toBe(404);
  });
});
