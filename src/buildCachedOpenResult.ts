/**
 * Build minimal `CachedOpenResult` for `CacheService` — no bodies, no raw auth blob, redacted addresses.
 */

import { summarizeAuthenticationResults } from './core/cache/authSummaryForCache';
import { redactEmailLocalPartsInLine } from './core/cache/redactEmailLine';
import { normalizePolicyAddress, stripDotsEdges } from './core/policy/senderListNormalize';
import type { CachedOpenResult } from './core/cache/openResultCacheCodec';
import type { EmailEnrichment, EmailInput, RiskResult } from './core/types';

const MAX_ANCHORS_IN_CACHE = 150;

function mailboxFromLine(input: EmailInput): string {
  return input.from.address
    ? `${input.from.displayName ? `"${input.from.displayName}" ` : ''}<${input.from.address}>`
    : input.fromRaw;
}

function mailboxReplyLine(input: EmailInput): string {
  return input.replyTo?.address
    ? `${input.replyTo.displayName ? `"${input.replyTo.displayName}" ` : ''}<${input.replyTo.address}>`
    : input.replyToRaw.trim() || '(none)';
}

function redactLocalSegment(local: string): string {
  if (local.length <= 1) {
    return '*';
  }
  return `${local[0]}***`;
}

export function buildCachedOpenResult(
  messageId: string,
  input: EmailInput,
  riskUnfiltered: RiskResult,
  authHeaders: string | null,
  authHint: string | null,
  enrichment?: EmailEnrichment
): CachedOpenResult {
  const fromLine = mailboxFromLine(input);
  const replyLine = mailboxReplyLine(input);
  const fromLocalRedactedLine =
    input.from.address && input.from.domain
      ? `${redactLocalSegment(input.from.localPart)} @ ${input.from.domain}`
      : '';

  return {
    messageId,
    cachedAt: Date.now(),
    senderDomain: stripDotsEdges(input.from.domain ?? ''),
    fromAddressNorm: normalizePolicyAddress(input.from.address ?? ''),
    fromDomainNorm: stripDotsEdges(input.from.domain ?? ''),
    replyAddressNorm: normalizePolicyAddress(input.replyTo?.address ?? ''),
    replyDomainNorm: stripDotsEdges(input.replyTo?.domain ?? ''),
    riskUnfiltered,
    fromDisplay: redactEmailLocalPartsInLine(fromLine),
    replyToDisplay: redactEmailLocalPartsInLine(replyLine),
    fromLocalRedactedLine,
    subject: input.subject || '',
    attCount: input.attachments.length,
    authSummary: summarizeAuthenticationResults(authHeaders),
    authHint,
    anchors: input.anchors.slice(0, MAX_ANCHORS_IN_CACHE).map((a) => ({ href: a.href, text: a.text })),
    enrichment,
  };
}
