/** Phase 4 — email-level heuristics (tune freely). */

export const RISK_SCORE_HIGH = 60;
export const RISK_SCORE_MEDIUM = 30;

/** Cap URL scoring loop to limit CPU on crafted mega-HTML (display may still list more). */
export const MAX_ANCHORS_TO_SCORE = 100;

export const EMAIL_RULE_WEIGHTS = {
  AUTH_SPF_FAIL: 45, // alone can push past SUSPICIOUS (30)
  AUTH_DKIM_FAIL: 45,
  AUTH_DMARC_FAIL: 45,
  AUTH_HEADERS_MISSING: 10, // API/RFC822 path failed — auth rules skipped (analyst context)
  REPLY_TO_DOMAIN_MISMATCH: 15, // common on newsletters / ticketing; keep below “single-shot HIGH”
  DISPLAY_BRAND_ON_FREEMAIL: 38, // “PayPal” display name + gmail.com From → impersonation
  URGENCY_LANGUAGE: 20,
  CREDENTIAL_BAIT: 22,
  ATTACHMENT_DANGEROUS_EXT: 50,
  ATTACHMENT_MACRO_OFFICE: 35,
  ATTACHMENT_MIME_MISMATCH: 28,
  /** From host’s zone missing (NXDOMAIN) — possible forged / typo domain. */
  FROM_DOMAIN_DNS_NX: 18,
  /** NOERROR but no MX RR — unusual for domains that claim to send mail. */
  FROM_DOMAIN_NO_MX: 10,
  /** At least one https link matched Google Safe Browsing (optional API key). */
  SAFE_BROWSING_URL_THREAT: 52,
  /** At least one https link has VT last_analysis_stats.malicious > 0 (optional API key). */
  VT_URL_MALICIOUS: 50,
  /** From domain RDAP registration date within 90 days (new domains used in phishing). */
  FROM_DOMAIN_YOUNG_RDAP: 22,
  /** Public IPv4 in a link has VT last_analysis_stats.malicious > 0 (optional API key). */
  VT_IP_MALICIOUS: 48,
  /** User blocklist match (From or Reply-To); not toggleable in settings. */
  USER_BLOCKLIST: 58,
} as const;

/** If From is on these domains but display name looks like a major brand → flag. */
export const FREEMAIL_FROM_DOMAINS = new Set([
  'gmail.com',
  'googlemail.com',
  'yahoo.com',
  'ymail.com',
  'hotmail.com',
  'outlook.com',
  'live.com',
  'msn.com',
  'icloud.com',
  'me.com',
  'aol.com',
  'protonmail.com',
  'proton.me',
]);

/** Display-name tokens that imply a brand / institution (case-insensitive substring). */
export const SPOOFABLE_BRAND_MARKERS = [
  'paypal',
  'amazon',
  'microsoft',
  'google',
  'apple',
  'wells fargo',
  'bank of america',
  'chase',
  'stripe',
  'linkedin',
  'facebook',
  'instagram',
  'netflix',
  'fedex',
  'dhl',
  'ups',
  'irs',
  'coinbase',
  'binance',
];

export const URGENCY_PHRASES = [
  'urgent',
  'immediately',
  'act now',
  'within 24 hours',
  'within 48 hours',
  'account suspended',
  'account will be closed',
  'final notice',
  'time sensitive',
  'expires today',
  'verify immediately',
];

export const CREDENTIAL_PHRASES = [
  'verify your account',
  'confirm your identity',
  'reset your password',
  'password reset',
  'unusual activity',
  'click here to verify',
  'validate your account',
  'update payment',
  'confirm your email',
];

export const DANGEROUS_ATTACHMENT_EXTENSIONS = new Set([
  'exe',
  'scr',
  'bat',
  'cmd',
  'com',
  'pif',
  'msi',
  'js',
  'jse',
  'vbs',
  'vbe',
  'ws',
  'wsc',
  'wsf',
  'wsh',
  'ps1',
  'hta',
  'cpl',
  'msc',
  'reg',
  'lnk',
  'iso',
  'img',
  'dmg',
]);

export const MACRO_OFFICE_EXTENSIONS = new Set(['docm', 'xlsm', 'pptm', 'xltm', 'potm']);
