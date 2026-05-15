/**
 * All user-toggleable scoring signals (codes must match `ScoreReason.code` from rules).
 * Each `userLabel` starts with the same `code` shown on the card (e.g. under suspected links),
 * then the same wording as the scoring rule’s `message` (static template where messages vary).
 *
 * `group` must appear exactly once in `THREAT_GROUP_ORDER`; array order is the order of rows
 * within each settings section.
 */

export interface ThreatToggleDef {
  readonly code: string;
  readonly group: string;
  readonly userLabel: string;
}

export const THREAT_TOGGLES: readonly ThreatToggleDef[] = [
  // --- Authentication (mail headers: SPF / DKIM / DMARC) ---
  {
    code: 'AUTH_SPF_FAIL',
    group: 'Authentication',
    userLabel: 'AUTH_SPF_FAIL — Authentication-Results indicates SPF fail or softfail.',
  },
  {
    code: 'AUTH_DKIM_FAIL',
    group: 'Authentication',
    userLabel: 'AUTH_DKIM_FAIL — Authentication-Results indicates DKIM fail.',
  },
  {
    code: 'AUTH_DMARC_FAIL',
    group: 'Authentication',
    userLabel: 'AUTH_DMARC_FAIL — Authentication-Results indicates DMARC fail.',
  },
  {
    code: 'AUTH_HEADERS_MISSING',
    group: 'Authentication',
    userLabel:
      'AUTH_HEADERS_MISSING — Could not read authentication headers; SPF/DKIM/DMARC checks were skipped.',
  },

  // --- Identity (From / Reply-To / display-name tricks) ---
  {
    code: 'REPLY_TO_DOMAIN_MISMATCH',
    group: 'Identity',
    userLabel:
      'REPLY_TO_DOMAIN_MISMATCH — Reply-To domain differs from From domain (both hostnames appear on the card).',
  },
  {
    code: 'DISPLAY_BRAND_ON_FREEMAIL',
    group: 'Identity',
    userLabel:
      'DISPLAY_BRAND_ON_FREEMAIL — From display name mentions a brand-like phrase but From is consumer freemail (brand and domain on the card).',
  },

  // --- Sender domain (DNS on the From host; optional MX lookup) ---
  {
    code: 'FROM_DOMAIN_DNS_NX',
    group: 'Sender domain (DNS)',
    userLabel:
      'FROM_DOMAIN_DNS_NX — From domain has no DNS zone (NXDOMAIN) — address may be forged or typo-squatted (domain on the card).',
  },
  {
    code: 'FROM_DOMAIN_NO_MX',
    group: 'Sender domain (DNS)',
    userLabel:
      'FROM_DOMAIN_NO_MX — From domain has no MX records (unusual for mail-capable hosts; domain on the card).',
  },
  {
    code: 'FROM_DOMAIN_YOUNG_RDAP',
    group: 'Sender domain (DNS)',
    userLabel:
      'FROM_DOMAIN_YOUNG_RDAP — From domain was registered recently per public RDAP (domain and age on the card).',
  },

  // --- Message wording (subject + plain body text) ---
  {
    code: 'URGENCY_LANGUAGE',
    group: 'Message wording',
    userLabel:
      'URGENCY_LANGUAGE — Body or subject contains urgency phrase(s) from the scanner list (matched phrases on the card).',
  },
  {
    code: 'CREDENTIAL_BAIT',
    group: 'Message wording',
    userLabel:
      'CREDENTIAL_BAIT — Body or subject contains credential-bait phrase(s) from the scanner list (matched phrases on the card).',
  },

  // --- Attachments ---
  {
    code: 'ATTACHMENT_DANGEROUS_EXT',
    group: 'Attachments',
    userLabel:
      'ATTACHMENT_DANGEROUS_EXT — Attachment filename ends with a dangerous extension (filename and extension on the card).',
  },
  {
    code: 'ATTACHMENT_MACRO_OFFICE',
    group: 'Attachments',
    userLabel:
      'ATTACHMENT_MACRO_OFFICE — Attachment is a macro-enabled Office type (filename and extension on the card).',
  },
  {
    code: 'ATTACHMENT_MIME_MISMATCH',
    group: 'Attachments',
    userLabel:
      'ATTACHMENT_MIME_MISMATCH — Attachment claims “.pdf” but MIME looks executable (name and MIME on the card).',
  },

  // --- Links (href + visible text heuristics, then optional URL reputation API) ---
  {
    code: 'NOT_HTTPS',
    group: 'Links',
    userLabel: 'NOT_HTTPS — URL uses a non-https scheme instead of https (exact scheme on the card).',
  },
  {
    code: 'URL_USERINFO_TRICK',
    group: 'Links',
    userLabel:
      'URL_USERINFO_TRICK — URL contains a username/password in the authority (common phishing trick).',
  },
  {
    code: 'PRIVATE_OR_LOOPBACK_IP',
    group: 'Links',
    userLabel:
      'PRIVATE_OR_LOOPBACK_IP — Host is a private or loopback IPv4 — almost never legitimate in email links.',
  },
  {
    code: 'RAW_IP_HOST',
    group: 'Links',
    userLabel: 'RAW_IP_HOST — Host is a raw public IPv4 address.',
  },
  {
    code: 'PUNYCODE_OR_IDN',
    group: 'Links',
    userLabel: 'PUNYCODE_OR_IDN — Host contains punycode (xn--), often used in homograph attacks.',
  },
  {
    code: 'DEEP_SUBDOMAIN',
    group: 'Links',
    userLabel:
      'DEEP_SUBDOMAIN — Host has many labels, which is sometimes used to hide the real registrable domain.',
  },
  {
    code: 'SUSPICIOUS_TLD',
    group: 'Links',
    userLabel: 'SUSPICIOUS_TLD — TLD is often abused in phishing (exact suffix on the card).',
  },
  {
    code: 'DOMAIN_TEXT_MISMATCH',
    group: 'Links',
    userLabel:
      'DOMAIN_TEXT_MISMATCH — Link text mentions a domain that does not match the href host (domains on the card).',
  },
  {
    code: 'URL_UNPARSEABLE',
    group: 'Links',
    userLabel: 'URL_UNPARSEABLE — Could not parse URL after unwrap (preview on the card).',
  },
  {
    code: 'SAFE_BROWSING_URL_THREAT',
    group: 'Links',
    userLabel:
      'SAFE_BROWSING_URL_THREAT — At least one link matched Google Safe Browsing threat lists (when API key is configured).',
  },
  {
    code: 'VT_URL_MALICIOUS',
    group: 'Links',
    userLabel:
      'VT_URL_MALICIOUS — At least one link was flagged malicious by VirusTotal URL scan (when API key is configured).',
  },
  {
    code: 'VT_IP_MALICIOUS',
    group: 'Links',
    userLabel:
      'VT_IP_MALICIOUS — A link points to a public IPv4 address flagged malicious by VirusTotal IP report (when API key is configured).',
  },
] as const;

export const ALL_THREAT_TOGGLE_CODES: readonly string[] = THREAT_TOGGLES.map((t) => t.code);

export const THREAT_TOGGLE_CODE_SET: ReadonlySet<string> = new Set(ALL_THREAT_TOGGLE_CODES);

/** Maps each toggle `code` to its settings / card category label. */
const THREAT_CODE_TO_CATEGORY: ReadonlyMap<string, string> = new Map(
  THREAT_TOGGLES.map((t) => [t.code, t.group] as [string, string])
);

/** Same bucket names as the settings card (`THREAT_GROUP_ORDER`). */
export function threatCategoryForCode(code: string): string {
  return THREAT_CODE_TO_CATEGORY.get(code) ?? 'Other';
}

/** Section order on the settings card (must list every `group` in `THREAT_TOGGLES` exactly once). */
export const THREAT_GROUP_ORDER = [
  'Authentication',
  'Identity',
  'Sender domain (DNS)',
  'Message wording',
  'Attachments',
  'Links',
] as const;

export function threatGroupFieldId(group: string): string {
  return `th_inc_${group.replace(/\s+/g, '_').replace(/[^a-zA-Z0-9_]/g, '')}`;
}
