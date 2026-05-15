import { DEEP_SUBDOMAIN_MIN_LABELS, SUSPICIOUS_TLDS, URL_RULE_WEIGHTS } from '../config/scoringConfig';
import type { ScoreReason, UrlScoreResult } from '../types';
import { coerceToParsableUrl, parseHttpUrlLenient, sanitizeUrlString } from './parseHttpUrlLenient';
import { unwrapRedirect } from './unwrapRedirect';

const IPV4_HOST = /^(?:\d{1,3}\.){3}\d{1,3}$/;

/** Avoid ReDoS on pathological “a-a-a-…” style strings when matching domain-like tokens. */
const MAX_VISIBLE_TEXT_FOR_DOMAIN_SCAN = 4000;

function stripWww(h: string): string {
  const x = h.toLowerCase();
  return x.startsWith('www.') ? x.slice(4) : x;
}

/** Domains / host-like tokens in free text (best-effort). */
function domainsInText(text: string): string[] {
  if (text.length > MAX_VISIBLE_TEXT_FOR_DOMAIN_SCAN) {
    return [];
  }
  const t = text.toLowerCase();
  const re = /\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:[a-z]{2,}|xn--[a-z0-9-]+)\b/g;
  const found = t.match(re) ?? [];
  const out: string[] = [];
  const seen = new Set<string>();
  for (const d of found) {
    const clean = d.replace(/\.$/, '');
    if (clean.length < 4 || !clean.includes('.')) {
      continue;
    }
    if (!seen.has(clean)) {
      seen.add(clean);
      out.push(clean);
    }
  }
  return out;
}

function sameOrParentDomain(a: string, b: string): boolean {
  const x = stripWww(a);
  const y = stripWww(b);
  if (x === y) {
    return true;
  }
  if (x.endsWith('.' + y) || y.endsWith('.' + x)) {
    return true;
  }
  return false;
}

function isPrivateOrLoopbackIpv4(host: string): boolean {
  if (!IPV4_HOST.test(host)) {
    return false;
  }
  const parts = host.split('.').map((x) => Number(x));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return false;
  }
  const [a, b] = parts;
  if (a === 10) {
    return true;
  }
  if (a === 127) {
    return true;
  }
  if (a === 192 && b === 168) {
    return true;
  }
  if (a === 172 && b >= 16 && b <= 31) {
    return true;
  }
  return false;
}

/** First domain token in visible text that does not match href host (order-sensitive). */
function visibleHostMismatch(visibleText: string, hrefHost: string): ScoreReason | null {
  const host = stripWww(hrefHost);
  const candidates = domainsInText(visibleText);
  for (const c of candidates) {
    if (sameOrParentDomain(c, host)) {
      continue;
    }
    return {
      code: 'DOMAIN_TEXT_MISMATCH',
      message: `Link text mentions “${c}” but href host is “${host}”.`,
      weight: URL_RULE_WEIGHTS.DOMAIN_TEXT_MISMATCH,
    };
  }
  return null;
}

export function scoreUrl(hrefRaw: string, visibleText: string): UrlScoreResult {
  const reasons: ScoreReason[] = [];
  const unwrapped = unwrapRedirect(hrefRaw);
  const parsed = parseHttpUrlLenient(unwrapped);

  if (!parsed) {
    const normalized = coerceToParsableUrl(unwrapped);
    const preview = normalized.length > 120 ? `${normalized.slice(0, 119)}…` : normalized;
    return {
      score: URL_RULE_WEIGHTS.URL_UNPARSEABLE,
      reasons: [
        {
          code: 'URL_UNPARSEABLE',
          message: `Could not parse URL after unwrap (“${preview}”).`,
          weight: URL_RULE_WEIGHTS.URL_UNPARSEABLE,
        },
      ],
    };
  }

  const host = parsed.hostname;
  const scheme = parsed.protocol.toLowerCase();

  // Non-HTTPS links are easier to strip or MITM in hostile networks.
  if (scheme !== 'https:') {
    reasons.push({
      code: 'NOT_HTTPS',
      message: `URL uses ${scheme || '(no scheme)'} instead of https.`,
      weight: URL_RULE_WEIGHTS.NOT_HTTPS,
    });
  }

  // user@evil looks like a mailbox; some clients highlight the wrong segment.
  if (parsed.username || parsed.password) {
    reasons.push({
      code: 'URL_USERINFO_TRICK',
      message: 'URL contains a username/password in the authority (common phishing trick).',
      weight: URL_RULE_WEIGHTS.URL_USERINFO_TRICK,
    });
  }

  if (IPV4_HOST.test(host)) {
    if (isPrivateOrLoopbackIpv4(host)) {
      reasons.push({
        code: 'PRIVATE_OR_LOOPBACK_IP',
        message: `Host is a private or loopback IPv4 (${host}) — almost never legitimate in email links.`,
        weight: URL_RULE_WEIGHTS.PRIVATE_OR_LOOPBACK_IP,
      });
    } else {
      // Public IP literals are rare in benign marketing; common in phish / direct C2.
      reasons.push({
        code: 'RAW_IP_HOST',
        message: `Host is a raw public IPv4 address (${host}).`,
        weight: URL_RULE_WEIGHTS.RAW_IP_HOST,
      });
    }
  }

  if (host.includes('xn--')) {
    reasons.push({
      code: 'PUNYCODE_OR_IDN',
      message: 'Host contains punycode (xn--), often used in homograph attacks.',
      weight: URL_RULE_WEIGHTS.PUNYCODE_OR_IDN,
    });
  }

  const labels = host.split('.').filter(Boolean);
  if (labels.length >= DEEP_SUBDOMAIN_MIN_LABELS) {
    reasons.push({
      code: 'DEEP_SUBDOMAIN',
      message: `Host has many labels (${labels.length}), which is sometimes used to hide the real registrable domain.`,
      weight: URL_RULE_WEIGHTS.DEEP_SUBDOMAIN,
    });
  }

  const tld = labels.length ? labels[labels.length - 1] : '';
  if (tld && SUSPICIOUS_TLDS.has(tld)) {
    reasons.push({
      code: 'SUSPICIOUS_TLD',
      message: `TLD “.${tld}” is often abused in phishing.`,
      weight: URL_RULE_WEIGHTS.SUSPICIOUS_TLD,
    });
  }

  const mm = visibleHostMismatch(sanitizeUrlString(visibleText), host);
  if (mm) {
    reasons.push(mm);
  }

  const score = reasons.reduce((s, r) => s + r.weight, 0);
  return { score, reasons };
}
