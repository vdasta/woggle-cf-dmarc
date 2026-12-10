import PostalMime from "postal-mime";
import { gunzipSync, unzipSync } from "fflate";

/** Hard cap on decompressed XML per email (shared by all its attachments), to defend against compression bombs. */
export const MAX_XML_BYTES = 20 * 1024 * 1024;

/** Tracks how many decompressed bytes one email may still produce. */
export class ByteBudget {
  constructor(public remaining = MAX_XML_BYTES) {}
  /** Throws when `bytes` would exceed what's left. */
  check(bytes: number, what: string): void {
    if (bytes > this.remaining) throw new Error(`${what}: decompressed size exceeds the ${MAX_XML_BYTES} byte limit`);
  }
  take(bytes: number, what: string): void {
    this.check(bytes, what);
    this.remaining -= bytes;
  }
}

export interface ExtractedReport {
  filename: string;
  xml: string;
}

const decoder = new TextDecoder();

function toBytes(content: ArrayBuffer | Uint8Array | string): Uint8Array {
  if (typeof content === "string") return new TextEncoder().encode(content);
  return content instanceof Uint8Array ? content : new Uint8Array(content);
}

function isGzip(b: Uint8Array): boolean {
  return b.length > 2 && b[0] === 0x1f && b[1] === 0x8b;
}

function isZip(b: Uint8Array): boolean {
  return b.length > 4 && b[0] === 0x50 && b[1] === 0x4b && b[2] === 0x03 && b[3] === 0x04;
}

function looksLikeXml(b: Uint8Array): boolean {
  const head = decoder.decode(b.subarray(0, 512)).trimStart();
  return head.startsWith("<?xml") || head.startsWith("<feedback");
}

/** gunzip's ISIZE trailer is the uncompressed size mod 2^32; good enough as a pre-check. */
function gzipDeclaredSize(b: Uint8Array): number {
  const n = b.length;
  return (b[n - 4] | (b[n - 3] << 8) | (b[n - 2] << 16) | (b[n - 1] << 24)) >>> 0;
}

/** Turns one attachment (gzip, zip or plain XML) into zero or more XML documents. */
export function decodeAttachment(
  filename: string,
  content: ArrayBuffer | Uint8Array | string,
  budget: ByteBudget = new ByteBudget(),
): ExtractedReport[] {
  const bytes = toBytes(content);
  if (isGzip(bytes)) {
    // Check the declared size before inflating, then the real size after.
    budget.check(gzipDeclaredSize(bytes), filename);
    const out = gunzipSync(bytes);
    budget.take(out.length, filename);
    return looksLikeXml(out) ? [{ filename, xml: decoder.decode(out) }] : [];
  }
  if (isZip(bytes)) {
    const files = unzipSync(bytes, {
      filter: (f) => {
        const wanted = /\.xml$/i.test(f.name) || !f.name.includes(".");
        if (wanted) budget.take(f.originalSize, `${filename}/${f.name}`);
        return wanted;
      },
    });
    return Object.entries(files)
      .filter(([, data]) => looksLikeXml(data))
      .map(([name, data]) => ({ filename: `${filename}/${name}`, xml: decoder.decode(data) }));
  }
  if (looksLikeXml(bytes)) {
    budget.take(bytes.length, filename);
    return [{ filename, xml: decoder.decode(bytes) }];
  }
  return [];
}

/** Parses a raw RFC 822 message and returns every DMARC XML document it carries. */
export async function extractReports(raw: ArrayBuffer | Uint8Array | string): Promise<{
  subject?: string;
  from?: string;
  reports: ExtractedReport[];
}> {
  const email = await PostalMime.parse(raw);
  const reports: ExtractedReport[] = [];
  const budget = new ByteBudget();
  for (const att of email.attachments) {
    reports.push(...decodeAttachment(att.filename ?? "attachment", att.content, budget));
  }
  // A few reporters inline the XML as the message body instead of attaching it.
  if (reports.length === 0 && email.text && email.text.includes("<feedback")) {
    const start = email.text.indexOf("<");
    reports.push(...decodeAttachment("body.xml", email.text.slice(start), budget));
  }
  return { subject: email.subject, from: email.from?.address, reports };
}
