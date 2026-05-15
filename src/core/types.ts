/**
 * Plain shapes for scoring (Phase 2). No Gmail / Apps Script types here.
 */

export interface ParsedMailbox {
  /** Best-effort source fragment this row was parsed from */
  raw: string;
  displayName: string | null;
  /** Lowercased full address, e.g. user@example.com */
  address: string;
  localPart: string;
  domain: string;
}

export interface AttachmentMeta {
  name: string;
  mimeType: string;
  size: number;
}

export interface AnchorLink {
  href: string;
  /** Visible anchor text (collapsed whitespace) */
  text: string;
}

export interface ScoreReason {
  code: string;
  message: string;
  weight: number;
}

export interface UrlScoreResult {
  score: number;
  reasons: ScoreReason[];
}

export type RiskLevel = 'safe' | 'suspicious' | 'high';

export interface RiskResult {
  level: RiskLevel;
  score: number;
  emailReasons: ScoreReason[];
  urlReasons: ScoreReason[];
}

/** Snapshot built in the add-on from GmailMessage (no methods in core). */
export interface GmailMessageSnapshot {
  fromRaw: string;
  replyToRaw: string;
  subject: string;
  bodyPlain: string;
  bodyHtml: string;
  attachments: ReadonlyArray<AttachmentMeta>;
  /** From Gmail API `messages.get` METADATA (Authentication-Results, ARC, Received-SPF) */
  authenticationResultsRaw: string | null;
}

/**
 * Scoring input: bodies/links from GmailMessage + auth header lines from Gmail API metadata.
 */
export interface EmailInput {
  subject: string;
  fromRaw: string;
  replyToRaw: string;
  from: ParsedMailbox;
  replyTo: ParsedMailbox | null;
  bodyText: string;
  bodyHtml: string;
  anchors: AnchorLink[];
  attachments: AttachmentMeta[];
  /** Combined auth-related header values, or null if absent / fetch failed */
  authenticationResultsRaw: string | null;
  /** Optional DNS / Safe Browsing lookups (filled in Apps Script before `scoreEmail`). */
  enrichment?: EmailEnrichment;
}

/** Results of best-effort external checks; missing fields mean “not run” or inconclusive. */
export interface EmailEnrichment {
  /** Google Public DNS JSON `type=MX` for `from.domain` (skipped for freemail / invalid hosts). */
  fromDomainMx:
    | 'present'
    | 'absent'
    | 'nxdomain'
    | 'skipped_freemail'
    | 'skipped_invalid'
    | 'skipped_user_disabled'
    | 'skipped_budget'
    | 'unknown';
  /** Safe Browsing v4 `threatMatches:find` over a small sample of https links (Script property `SAFE_BROWSING_API_KEY`). */
  safeBrowsing:
    | 'clean'
    | 'threat_detected'
    | 'skipped_no_key'
    | 'skipped_no_https_urls'
    | 'skipped_user_disabled'
    | 'skipped_budget'
    | 'unknown';
  safeBrowsingDetail?: string;
  /** VirusTotal v3 URL scan over a small https sample (`VIRUSTOTAL_API_KEY` Script property). */
  virusTotalUrls:
    | 'clean'
    | 'malicious'
    | 'skipped_no_key'
    | 'skipped_no_https_urls'
    | 'skipped_user_disabled'
    | 'skipped_budget'
    | 'unknown';
  virusTotalDetail?: string;
  /** RDAP registration age for `from.domain` (no API key; direct registry RDAP where possible). */
  rdapFromDomain:
    | 'young'
    | 'established'
    | 'skipped_freemail'
    | 'skipped_invalid'
    | 'skipped_user_disabled'
    | 'skipped_budget'
    | 'skipped_no_registration_date'
    | 'unknown';
  rdapFromDomainDetail?: string;
  /** VirusTotal v3 IP report for public IPv4 link hosts (`VIRUSTOTAL_API_KEY`). */
  virusTotalIp:
    | 'clean'
    | 'malicious'
    | 'skipped_no_key'
    | 'skipped_no_public_ips'
    | 'skipped_user_disabled'
    | 'skipped_budget'
    | 'unknown';
  virusTotalIpDetail?: string;
  /** UrlFetch slots consumed on this score; shown on Summary as “External checks: N/M”. */
  httpCallsUsed?: number;
  httpCallsMax?: number;
}
