import { readFileSync } from "node:fs";
import { join } from "node:path";
import { gzipSync, zipSync, strToU8 } from "fflate";

export const fixture = (name: string) => readFileSync(join(__dirname, "fixtures", name), "utf8");

function b64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64").replace(/(.{76})/g, "$1\r\n");
}

/** Builds a minimal multipart email carrying one attachment, like the ones reporters send. */
export function mimeWithAttachment(filename: string, contentType: string, bytes: Uint8Array): ArrayBuffer {
  const msg = [
    "From: noreply-dmarc-support@google.com",
    "To: dmarc@example.com",
    `Subject: Report domain: example.com Submitter: google.com Report-ID: 1`,
    "MIME-Version: 1.0",
    'Content-Type: multipart/mixed; boundary="b1"',
    "",
    "--b1",
    "Content-Type: text/plain; charset=utf-8",
    "",
    "This is an aggregate report.",
    "--b1",
    `Content-Type: ${contentType}; name="${filename}"`,
    `Content-Disposition: attachment; filename="${filename}"`,
    "Content-Transfer-Encoding: base64",
    "",
    b64(bytes),
    "--b1--",
    "",
  ].join("\r\n");
  return new TextEncoder().encode(msg).buffer as ArrayBuffer;
}

export const gz = (xml: string) => gzipSync(strToU8(xml));
export const zip = (name: string, xml: string) => zipSync({ [name]: strToU8(xml) });
