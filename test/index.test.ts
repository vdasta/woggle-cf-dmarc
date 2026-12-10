import { describe, expect, it } from "vitest";
import { handleFetch, processEmail } from "../src/index";
import { summarize } from "../src/store";
import type { Env } from "../src/types";
import { createTestD1, createTestR2 } from "./d1";
import { fixture, gz, mimeWithAttachment } from "./helpers";

function setup(overrides: Partial<Env> = {}) {
  const posthog: any[] = [];
  const fetchMock = (async (url: string, init?: RequestInit) => {
    if (url.startsWith("https://cloudflare-dns.com/")) {
      const data = url.includes("10.1.240.54") ? "a10-1.smtp-out.amazonses.com." : undefined;
      return Response.json(data ? { Answer: [{ type: 12, data }] } : {});
    }
    if (url.endsWith("/batch/")) {
      posthog.push(JSON.parse(String(init?.body)));
      return new Response("ok");
    }
    throw new Error(`unexpected fetch ${url}`);
  }) as unknown as typeof fetch;
  const env: Env = {
    DB: createTestD1(),
    RAW: createTestR2(),
    ALLOWED_DOMAINS: "example.com",
    POSTHOG_API_KEY: "phc_test",
    POSTHOG_HOST: "https://ph.test",
    SUMMARY_TOKEN: "secret",
    ...overrides,
  };
  const deps = { fetch: fetchMock, now: () => new Date("2026-12-10T12:00:00Z"), id: () => "msg-1" };
  return { env, deps, posthog };
}

const googleMail = () => mimeWithAttachment("r.xml.gz", "application/gzip", gz(fixture("google.xml")));

describe("processEmail", () => {
  it("stores the raw email, the report and its records, and exports to PostHog", async () => {
    const { env, deps, posthog } = setup();
    const res = await processEmail(googleMail(), env, deps);
    expect(res.errors).toEqual([]);
    expect(res.rawKey).toBe("raw/2026/12/10/msg-1.eml");
    expect((env.RAW as any).objects.has(res.rawKey)).toBe(true);
    expect(res.stored).toEqual([{ policyDomain: "mail.example.com", reportId: "1234567890123456789", reporter: "google.com", records: 2 }]);

    expect(posthog).toHaveLength(1);
    const events = posthog[0].batch;
    expect(posthog[0].api_key).toBe("phc_test");
    expect(events).toHaveLength(2);
    expect(events[0].event).toBe("dmarc_report.record");
    expect(events[0].properties).toMatchObject({
      policy_domain: "mail.example.com",
      source_provider: "Amazon SES",
      message_count: 42,
      dmarc_pass: true,
    });

    const rows = await summarize(env.DB, 30_000);
    expect(rows).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ policy_domain: "mail.example.com", source_provider: "Amazon SES", messages: 42, dmarc_pass: 42 }),
        expect.objectContaining({ policy_domain: "mail.example.com", source_provider: "203.0.113.9", messages: 3, quarantined: 3 }),
      ]),
    );
  });

  it("ignores a report it has already stored", async () => {
    const { env, deps, posthog } = setup();
    await processEmail(googleMail(), env, deps);
    const again = await processEmail(googleMail(), env, deps);
    expect(again.stored).toEqual([]);
    expect(again.duplicates).toBe(1);
    expect(posthog).toHaveLength(1);
  });

  it("skips reports for domains outside ALLOWED_DOMAINS", async () => {
    const { env, deps } = setup({ ALLOWED_DOMAINS: "woggle.test" });
    const res = await processEmail(googleMail(), env, deps);
    expect(res.stored).toEqual([]);
    expect(res.skipped[0]).toMatch(/not in ALLOWED_DOMAINS/);
  });

  it("works without PostHog or reverse DNS", async () => {
    const { env, deps, posthog } = setup({ POSTHOG_API_KEY: undefined, RESOLVE_SOURCES: "false" });
    const res = await processEmail(googleMail(), env, { ...deps, fetch: (() => { throw new Error("no network"); }) as any });
    expect(res.errors).toEqual([]);
    expect(res.stored).toHaveLength(1);
    expect(posthog).toHaveLength(0);
  });
});

describe("GET /summary", () => {
  it("requires the bearer token", async () => {
    const { env } = setup();
    expect((await handleFetch(new Request("https://w.test/summary"), env)).status).toBe(401);
    const ok = await handleFetch(new Request("https://w.test/summary?days=7", { headers: { authorization: "Bearer secret" } }), env);
    expect(ok.status).toBe(200);
    expect(await ok.json()).toEqual({ days: 7, rows: [] });
  });

  it("is disabled without SUMMARY_TOKEN", async () => {
    const { env } = setup({ SUMMARY_TOKEN: undefined });
    expect((await handleFetch(new Request("https://w.test/summary"), env)).status).toBe(404);
  });
});
