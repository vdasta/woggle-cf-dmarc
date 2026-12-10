import { describe, expect, it } from "vitest";
import { dmarcPass, isAllowedDomain, parseAggregateReport, parseAllowedDomains } from "../src/parse";
import { fixture } from "./helpers";

describe("parseAggregateReport", () => {
  it("parses metadata, policy and every record", () => {
    const r = parseAggregateReport(fixture("google.xml"));
    expect(r.orgName).toBe("google.com");
    expect(r.reportId).toBe("1234567890123456789");
    expect(r.dateBegin).toBe(1765324800);
    expect(r.policy).toEqual({ domain: "mail.example.com", adkim: "r", aspf: "r", p: "quarantine", sp: "quarantine", pct: 100 });
    expect(r.records).toHaveLength(2);
    const [ok, bad] = r.records;
    expect(ok.count).toBe(42);
    expect(ok.dkimResults).toEqual([
      { domain: "mail.example.com", result: "pass", selector: "abc123" },
      { domain: "amazonses.com", result: "pass", selector: "xyz" },
    ]);
    expect(dmarcPass(ok)).toBe(true);
    expect(bad.disposition).toBe("quarantine");
    expect(bad.reasons).toEqual([{ type: "forwarded", comment: "looks forwarded" }]);
    expect(dmarcPass(bad)).toBe(false);
  });

  it("handles single records, IPv6 sources and mixed-case domains", () => {
    const r = parseAggregateReport(fixture("microsoft.xml"));
    expect(r.records).toHaveLength(1);
    expect(r.records[0].sourceIp).toBe("2a00:1450:4864:20::22a");
    expect(r.records[0].headerFrom).toBe("example.com");
    expect(r.records[0].spfResults).toEqual([{ domain: "example.com", result: "fail", scope: "mfrom" }]);
    expect(dmarcPass(r.records[0])).toBe(true);
  });

  it("rejects documents that are not aggregate reports", () => {
    expect(() => parseAggregateReport("<?xml version='1.0'?><html></html>")).toThrow(/feedback/);
  });
});

describe("isAllowedDomain", () => {
  const allowed = parseAllowedDomains(" example.com, other.org ");
  it("matches the domain and its subdomains only", () => {
    expect(isAllowedDomain("example.com", allowed)).toBe(true);
    expect(isAllowedDomain("m.example.com", allowed)).toBe(true);
    expect(isAllowedDomain("EXAMPLE.COM.", allowed)).toBe(true);
    expect(isAllowedDomain("notexample.com", allowed)).toBe(false);
    expect(isAllowedDomain("example.com.evil.net", allowed)).toBe(false);
  });
});
