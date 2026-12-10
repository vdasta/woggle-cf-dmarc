export interface Env {
  DB: D1Database;
  RAW: R2Bucket;
  /** Comma-separated domains whose reports are accepted. Subdomains of each match too. */
  ALLOWED_DOMAINS: string;
  POSTHOG_HOST?: string;
  /** PostHog project API key (phc_...). When unset, PostHog export is skipped. */
  POSTHOG_API_KEY?: string;
  /** Bearer token for GET /summary. When unset, the endpoint is disabled. */
  SUMMARY_TOKEN?: string;
  /** Optional address to forward every incoming report email to (must be a verified Email Routing destination). */
  FORWARD_TO?: string;
  /** Set to "false" to skip reverse-DNS lookups of source IPs. */
  RESOLVE_SOURCES?: string;
}

export interface AuthResult {
  domain: string;
  result: string;
  selector?: string;
  scope?: string;
}

export interface ReportRecord {
  sourceIp: string;
  count: number;
  disposition: string;
  /** DMARC-aligned DKIM result from policy_evaluated. */
  dkim: string;
  /** DMARC-aligned SPF result from policy_evaluated. */
  spf: string;
  reasons: { type: string; comment?: string }[];
  headerFrom: string;
  envelopeFrom?: string;
  envelopeTo?: string;
  dkimResults: AuthResult[];
  spfResults: AuthResult[];
  sourceHost?: string;
  sourceProvider?: string;
}

export interface AggregateReport {
  orgName: string;
  orgEmail?: string;
  reportId: string;
  dateBegin: number;
  dateEnd: number;
  policy: {
    domain: string;
    adkim?: string;
    aspf?: string;
    p?: string;
    sp?: string;
    pct?: number;
  };
  records: ReportRecord[];
}
