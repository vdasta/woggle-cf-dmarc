/**
 * Labels a sending IP by its reverse-DNS (PTR) name, so reports read as
 * "Amazon SES" or "SendGrid" instead of bare IPs.
 */

const PROVIDERS: [suffix: string, label: string][] = [
  ["amazonses.com", "Amazon SES"],
  ["sendgrid.net", "SendGrid"],
  ["mailgun.net", "Mailgun"],
  ["mailgun.org", "Mailgun"],
  ["google.com", "Google"],
  ["googlemail.com", "Google"],
  ["outlook.com", "Microsoft"],
  ["protection.outlook.com", "Microsoft"],
  ["cloudflare.net", "Cloudflare"],
  ["cloudflare.com", "Cloudflare"],
  ["postmarkapp.com", "Postmark"],
  ["mtasv.net", "Postmark"],
  ["sparkpostmail.com", "SparkPost"],
  ["mcsv.net", "Mailchimp"],
  ["mandrillapp.com", "Mailchimp Transactional"],
  ["rsgsv.net", "Mailchimp"],
  ["mailjet.com", "Mailjet"],
  ["zoho.com", "Zoho"],
  ["hubspotemail.net", "HubSpot"],
  ["salesforce.com", "Salesforce"],
  ["exacttarget.com", "Salesforce Marketing Cloud"],
  ["yahoo.com", "Yahoo"],
  ["fastmail.com", "Fastmail"],
  ["messagingengine.com", "Fastmail"],
  ["resend.com", "Resend"],
  ["smtp.com", "SMTP.com"],
];

export function providerForHost(host: string | undefined): string | undefined {
  if (!host) return undefined;
  const h = host.toLowerCase().replace(/\.$/, "");
  for (const [suffix, label] of PROVIDERS) {
    if (h === suffix || h.endsWith(`.${suffix}`)) return label;
  }
  // Fall back to the registrable-looking last two labels, e.g. "example.net".
  const parts = h.split(".");
  return parts.length >= 2 ? parts.slice(-2).join(".") : undefined;
}

export function ptrName(ip: string): string | null {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) {
    return `${ip.split(".").reverse().join(".")}.in-addr.arpa`;
  }
  if (ip.includes(":")) {
    const [head, tail = ""] = ip.split("::");
    const h = head ? head.split(":") : [];
    const t = tail ? tail.split(":") : [];
    const missing = 8 - h.length - t.length;
    if (missing < 0) return null;
    const groups = [...h, ...Array(ip.includes("::") ? missing : 0).fill("0"), ...t];
    if (groups.length !== 8) return null;
    const nibbles = groups.map((g) => g.padStart(4, "0")).join("").split("");
    return `${nibbles.reverse().join(".")}.ip6.arpa`;
  }
  return null;
}

type Fetch = typeof fetch;

/** Looks up PTR names over DNS-over-HTTPS. Failures resolve to undefined. */
export async function resolveHosts(
  ips: string[],
  opts: { fetch?: Fetch; limit?: number } = {},
): Promise<Map<string, string | undefined>> {
  const doFetch = opts.fetch ?? fetch;
  const unique = [...new Set(ips)].slice(0, opts.limit ?? 50);
  const out = new Map<string, string | undefined>();
  await Promise.all(
    unique.map(async (ip) => {
      const name = ptrName(ip);
      if (!name) return out.set(ip, undefined);
      try {
        const res = await doFetch(`https://cloudflare-dns.com/dns-query?name=${name}&type=PTR`, {
          headers: { accept: "application/dns-json" },
        });
        if (!res.ok) return out.set(ip, undefined);
        const body = (await res.json()) as { Answer?: { type: number; data: string }[] };
        const ptr = body.Answer?.find((a) => a.type === 12)?.data;
        out.set(ip, ptr?.replace(/\.$/, "").toLowerCase());
      } catch {
        out.set(ip, undefined);
      }
    }),
  );
  return out;
}
