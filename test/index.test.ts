import { describe, expect, it } from "vitest";
import { handleFetch, processEmail, retryExports } from "../src/index";
import { summarize } from "../src/store";
import type { Env } from "../src/types";
import { createTestD1, createTestR2 } from "./d1";
import { fixture, gz, mimeWithAttachment } from "./helpers";

function setup(overrides: Partial<Env> = {}) {
  const posthog: any[] = [];
  const control = { posthogDown: false };
  const fetchMock = (async (url: string, init?: RequestInit) => {
    if (url.startsWith("https://cloudflare-dns.com/")) {
      const data = url.includes("10.1.240.54") ? "a10-1.smtp-out.amazonses.com." : undefined;
      return Response.json(data ? { Answer: [{ type: 12, data }] } : {});
    }
    if (url.endsWith("/batch/")) {
      if (control.posthogDown) return new Response("unavailable", { status: 503 });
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
  return { env, deps, posthog, control };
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

  it("retries a failed PostHog export on the next delivery, with stable event ids", async () => {
    const { env, deps, posthog, control } = setup();
    control.posthogDown = true;
    const first = await processEmail(googleMail(), env, deps);
    expect(first.stored).toHaveLength(1);
    expect(first.errors[0]).toMatch(/PostHog export failed/);

    control.posthogDown = false;
    const second = await processEmail(googleMail(), env, deps);
    expect(second.duplicates).toBe(1);
    expect(second.errors).toEqual([]);
    expect(posthog).toHaveLength(1);
    const ids = posthog[0].batch.map((e: any) => e.uuid);
    expect(new Set(ids).size).toBe(2);
    expect(ids[0]).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-8[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);

    const third = await processEmail(googleMail(), env, deps);
    expect(third.duplicates).toBe(1);
    expect(posthog).toHaveLength(1);
  });

  it("re-exports pending reports on the scheduled retry with the same event ids", async () => {
    const { env, deps, posthog, control } = setup();
    control.posthogDown = false;
    // Capture the ids a successful first export would have used.
    const ok = setup();
    await processEmail(googleMail(), ok.env, ok.deps);
    const expectedIds = ok.posthog[0].batch.map((e: any) => e.uuid);

    control.posthogDown = true;
    await processEmail(googleMail(), env, deps);
    expect(await retryExports(env, deps)).toEqual({ exported: 0, failed: 1 });

    control.posthogDown = false;
    expect(await retryExports(env, deps)).toEqual({ exported: 1, failed: 0 });
    expect(posthog).toHaveLength(1);
    expect(posthog[0].batch.map((e: any) => e.uuid)).toEqual(expectedIds);
    expect(posthog[0].batch[0].properties).toMatchObject({ source_provider: "Amazon SES", message_count: 42, dmarc_pass: true });
    expect(await retryExports(env, deps)).toEqual({ exported: 0, failed: 0 });
  });

  it("stores nothing when saving the records fails, so a redelivery can store the full report", async () => {
    const { env, deps } = setup({ POSTHOG_API_KEY: undefined });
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
