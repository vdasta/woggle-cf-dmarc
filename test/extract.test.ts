import { describe, expect, it } from "vitest";
import { gzipSync } from "fflate";
import { ByteBudget, decodeAttachment, extractReports, MAX_XML_BYTES } from "../src/extract";
import { fixture, gz, mimeWithAttachment, zip } from "./helpers";

const xml = fixture("google.xml");

describe("extractReports", () => {
  it("reads a gzip attachment", async () => {
    const out = await extractReports(mimeWithAttachment("r.xml.gz", "application/gzip", gz(xml)));
    expect(out.reports).toHaveLength(1);
    expect(out.reports[0].xml).toContain("<feedback>");
    expect(out.from).toBe("noreply-dmarc-support@google.com");
  });

  it("reads a zip attachment", async () => {
    const out = await extractReports(mimeWithAttachment("r.zip", "application/zip", zip("google.com!example.com!1!2.xml", xml)));
    expect(out.reports).toHaveLength(1);
    expect(out.reports[0].filename).toBe("r.zip/google.com!example.com!1!2.xml");
  });

  it("reads a plain XML attachment", async () => {
    const out = await extractReports(mimeWithAttachment("r.xml", "text/xml", new TextEncoder().encode(xml)));
    expect(out.reports).toHaveLength(1);
  });

  it("ignores messages without a report", async () => {
    const out = await extractReports(mimeWithAttachment("logo.png", "image/png", new Uint8Array([137, 80, 78, 71])));
    expect(out.reports).toEqual([]);
  });
});

describe("decodeAttachment", () => {
  it("refuses gzip that would inflate past the cap", () => {
    const big = gzipSync(new Uint8Array(MAX_XML_BYTES + 1));
    expect(() => decodeAttachment("bomb.gz", big)).toThrow(/exceeds/);
  });

  it("shares one budget across all attachments of an email", () => {
    const budget = new ByteBudget(xml.length * 2 + 10);
    decodeAttachment("a.gz", gz(xml), budget);
    decodeAttachment("b.gz", gz(xml), budget);
    expect(() => decodeAttachment("c.gz", gz(xml), budget)).toThrow(/exceeds/);
  });
});
