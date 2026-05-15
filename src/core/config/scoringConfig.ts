/** Tunable weights for Phase 3 URL heuristics. */

export const SUSPICIOUS_TLDS = new Set([
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'xyz',
  'top',
  'work',
  'zip',
  'mov',
  'click',
  'link',
  'buzz',
  'icu',
]);

/** Fire when hostname has at least this many labels (was 5; raised to cut legit enterprise noise). */
export const DEEP_SUBDOMAIN_MIN_LABELS = 6;

export const URL_RULE_WEIGHTS = {
  DOMAIN_TEXT_MISMATCH: 40, // visible anchor text names a domain unlike href host (impersonation / bait)
  RAW_IP_HOST: 50, // uncommon in benign marketing; often phishing or direct-to-IP C2
  PRIVATE_OR_LOOPBACK_IP: 65, // higher than public raw IP — almost never legitimate in email links
  PUNYCODE_OR_IDN: 25, // homograph / lookalike domains
  NOT_HTTPS: 12, // downgradable / mixed-content risk
  URL_USERINFO_TRICK: 45, // userinfo@host hides real host in some clients
  SUSPICIOUS_TLD: 22, // cheap / abuse-prone TLDs
  DEEP_SUBDOMAIN: 18, // long subdomain chains sometimes cloak the real registrable domain
  URL_UNPARSEABLE: 12,
} as const;
