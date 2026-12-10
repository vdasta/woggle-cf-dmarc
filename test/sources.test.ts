import { describe, expect, it } from "vitest";
import { providerForHost, ptrName, resolveHosts } from "../src/sources";

describe("ptrName", () => {
  it("builds IPv4 and IPv6 reverse names", () => {
    expect(ptrName("54.240.1.10")).toBe("10.1.240.54.in-addr.arpa");
    expect(ptrName("2a00:1450:4864:20::22a")).toBe(
      "a.2.2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.2.0.0.4.6.8.4.0.5.4.1.0.0.a.2.ip6.arpa",
    );
    expect(ptrName("not-an-ip")).toBeNull();
  });
});

describe("providerForHost", () => {
  it("labels known senders and falls back to the last two labels", () => {
    expect(providerForHost("a10-1.smtp-out.amazonses.com")).toBe("Amazon SES");
    expect(providerForHost("o1.ptr1234.em6312.sendgrid.net.")).toBe("SendGrid");
    expect(providerForHost("mail-sor-f41.google.com")).toBe("Google");
    expect(providerForHost("mx.unknown-host.net")).toBe("unknown-host.net");
    expect(providerForHost(undefined)).toBeUndefined();
  });
});

describe("resolveHosts", () => {
  it("returns PTR names and tolerates failures", async () => {
    const fake = (async (url: string) => {
      if (url.includes("10.1.240.54")) {
        return Response.json({ Answer: [{ type: 12, data: "a10-1.smtp-out.amazonses.com." }] });
      }
      throw new Error("network");
    }) as unknown as typeof fetch;
    const out = await resolveHosts(["54.240.1.10", "203.0.113.9"], { fetch: fake });
    expect(out.get("54.240.1.10")).toBe("a10-1.smtp-out.amazonses.com");
    expect(out.get("203.0.113.9")).toBeUndefined();
  });
});
