import {
  CREDENTIAL_PHRASES,
  EMAIL_RULE_WEIGHTS,
  FREEMAIL_FROM_DOMAINS,
  SPOOFABLE_BRAND_MARKERS,
  URGENCY_PHRASES,
} from '../config/emailScoringConfig';
import type { EmailInput, ScoreReason } from '../types';

export function scoreAuthenticationHeaderFailures(raw: string | null): ScoreReason[] {
  if (!raw?.trim()) {
    return [];
  }
  const t = raw.toLowerCase();
  const out: ScoreReason[] = [];

  // Hard fails in Authentication-Results (and similar) blobs
  if (/\bspf=(?:soft)?fail\b/.test(t)) {
    out.push({
      code: 'AUTH_SPF_FAIL',
      message: 'Authentication-Results indicates SPF fail or softfail.',
      weight: EMAIL_RULE_WEIGHTS.AUTH_SPF_FAIL,
    });
  }
  if (/\bdkim=(?:fail|permerror)\b/.test(t)) {
    out.push({
      code: 'AUTH_DKIM_FAIL',
      message: 'Authentication-Results indicates DKIM fail.',
      weight: EMAIL_RULE_WEIGHTS.AUTH_DKIM_FAIL,
    });
  }
  if (/\bdmarc=(?:fail|permerror)\b/.test(t)) {
    out.push({
      code: 'AUTH_DMARC_FAIL',
      message: 'Authentication-Results indicates DMARC fail.',
      weight: EMAIL_RULE_WEIGHTS.AUTH_DMARC_FAIL,
    });
  }
  return out;
}

/** When the Gmail API / RFC822 path returned nothing, auth-fail rules did not run — flag for analysts. */
export function scoreMissingAuthenticationHeaders(raw: string | null): ScoreReason[] {
  if (raw?.trim()) {
    return [];
  }
  return [
    {
      code: 'AUTH_HEADERS_MISSING',
      message: 'Could not read authentication headers; SPF/DKIM/DMARC checks were skipped.',
      weight: EMAIL_RULE_WEIGHTS.AUTH_HEADERS_MISSING,
    },
  ];
}

export function scoreReplyToDomainMismatch(input: EmailInput): ScoreReason[] {
  // Legit mailing lists / ticketing often set Reply-To on a different domain than From.
  const fromDom = input.from.domain;
  const rt = input.replyTo;
  if (!fromDom || !rt?.address || !rt.domain) {
    return [];
  }
  if (rt.domain === fromDom) {
    return [];
  }
  return [
    {
      code: 'REPLY_TO_DOMAIN_MISMATCH',
      message: `Reply-To domain “${rt.domain}” differs from From domain “${fromDom}”.`,
      weight: EMAIL_RULE_WEIGHTS.REPLY_TO_DOMAIN_MISMATCH,
    },
  ];
}

export function scoreDisplayBrandOnFreemail(input: EmailInput): ScoreReason[] {
  // Impersonation: brand-like display name while From is consumer freemail (e.g. "PayPal" <x@gmail.com>).
  const dom = input.from.domain;
  const dn = (input.from.displayName ?? '').toLowerCase();
  if (!dom || !FREEMAIL_FROM_DOMAINS.has(dom) || !dn) {
    return [];
  }
  for (const brand of SPOOFABLE_BRAND_MARKERS) {
    if (dn.includes(brand)) {
      return [
        {
          code: 'DISPLAY_BRAND_ON_FREEMAIL',
          message: `From display name mentions “${brand}” but message is sent from freemail “${dom}”.`,
          weight: EMAIL_RULE_WEIGHTS.DISPLAY_BRAND_ON_FREEMAIL,
        },
      ];
    }
  }
  return [];
}

export function scoreUrgencyAndCredentialPhrases(input: EmailInput): ScoreReason[] {
  const blob = `${input.subject}\n${input.bodyText}`.toLowerCase();
  const out: ScoreReason[] = [];
  const maxHits = 3;

  const urgencyMatched: string[] = [];
  for (const p of URGENCY_PHRASES) {
    if (blob.includes(p)) {
      urgencyMatched.push(p);
      if (urgencyMatched.length >= maxHits) {
        break;
      }
    }
  }
  if (urgencyMatched.length > 0) {
    out.push({
      code: 'URGENCY_LANGUAGE',
      message: `Body or subject contains urgency phrase(s): ${urgencyMatched.map((x) => `“${x}”`).join(', ')}.`,
      weight: EMAIL_RULE_WEIGHTS.URGENCY_LANGUAGE * urgencyMatched.length,
    });
  }

  const credentialMatched: string[] = [];
  for (const p of CREDENTIAL_PHRASES) {
    if (blob.includes(p)) {
      credentialMatched.push(p);
      if (credentialMatched.length >= maxHits) {
        break;
      }
    }
  }
  if (credentialMatched.length > 0) {
    out.push({
      code: 'CREDENTIAL_BAIT',
      message: `Body or subject contains credential-bait phrase(s): ${credentialMatched.map((x) => `“${x}”`).join(', ')}.`,
      weight: EMAIL_RULE_WEIGHTS.CREDENTIAL_BAIT * credentialMatched.length,
    });
  }
  return out;
}
