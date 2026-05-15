import { MAX_ANCHORS_TO_SCORE, RISK_SCORE_HIGH, RISK_SCORE_MEDIUM } from '../config/emailScoringConfig';
import type { EffectiveScoringBands } from '../config/getEffectiveScoringConfig';
import type { EmailInput, RiskLevel, RiskResult, ScoreReason, UrlScoreResult } from '../types';
import { scoreUrl } from './scoreUrl';
import {
  scoreAuthenticationHeaderFailures,
  scoreDisplayBrandOnFreemail,
  scoreMissingAuthenticationHeaders,
  scoreReplyToDomainMismatch,
  scoreUrgencyAndCredentialPhrases,
} from './scoreEmailSignals';
import { scoreAttachments } from './scoreAttachments';
import { scoreExternalEnrichment } from './scoreExternalEnrichment';
import { applySenderPolicyFromAddresses } from './applySenderPolicy';
import { applyThreatFilters } from './applyThreatFilters';

export interface ScoreEmailOptions {
  /** When set, matching `ScoreReason.code` rows are removed before totals and verdict. */
  disabledThreatCodes?: ReadonlySet<string>;
  /** Verdict bands; defaults to code constants from `emailScoringConfig`. */
  riskBands?: EffectiveScoringBands;
  /** When set, blocklist is applied after unfiltered scoring and before disabled-signal filtering. */
  senderPolicyAddresses?: {
    blocklistEntries: readonly string[];
    fromAddressNorm: string;
    fromDomainNorm: string;
    replyAddressNorm: string;
    replyDomainNorm: string;
  };
}

function sumWeights(reasons: ReadonlyArray<ScoreReason>): number {
  return reasons.reduce((s, r) => s + r.weight, 0);
}

function shortenForUrlContext(href: string, max: number): string {
  if (href.length <= max) {
    return href;
  }
  return `${href.slice(0, max - 1)}…`;
}

/**
 * Full heuristic score before per-user “disabled signals” prefs.
 * Cached card replay calls `applyThreatFilters` on this so toggles apply without a full rescore.
 */
export function computeRiskResultUnfiltered(input: EmailInput): RiskResult {
  const emailReasons: ScoreReason[] = [
    ...scoreAuthenticationHeaderFailures(input.authenticationResultsRaw),
    ...scoreMissingAuthenticationHeaders(input.authenticationResultsRaw),
    ...scoreReplyToDomainMismatch(input),
    ...scoreDisplayBrandOnFreemail(input),
    ...scoreUrgencyAndCredentialPhrases(input),
    ...scoreAttachments(input.attachments),
    ...scoreExternalEnrichment(input),
  ];

  const urlReasons: ScoreReason[] = [];
  const anchors = input.anchors.slice(0, MAX_ANCHORS_TO_SCORE);
  const urlCache = new Map<string, UrlScoreResult>();
  for (const a of anchors) {
    // `scoreUrl` uses visible text (e.g. domain mismatch); href alone is not a safe cache key.
    const cacheKey = `${a.href}\0${a.text}`;
    let res = urlCache.get(cacheKey);
    if (!res) {
      res = scoreUrl(a.href, a.text);
      urlCache.set(cacheKey, res);
    }
    const ctx = shortenForUrlContext(a.href, 500);
    for (const r of res.reasons) {
      urlReasons.push({
        code: r.code,
        message: `[${ctx}] ${r.message}`,
        weight: r.weight,
      });
    }
  }

  const score = sumWeights(emailReasons) + sumWeights(urlReasons);

  let level: RiskLevel = 'safe';
  if (score >= RISK_SCORE_HIGH) {
    level = 'high';
  } else if (score >= RISK_SCORE_MEDIUM) {
    level = 'suspicious';
  }

  return { level, score, emailReasons, urlReasons };
}

/** Same as `computeRiskResultUnfiltered`, then sender lists, then drops disabled signal codes from user prefs. */
export function scoreEmail(input: EmailInput, opts?: ScoreEmailOptions): RiskResult {
  const bands: EffectiveScoringBands = opts?.riskBands ?? {
    riskScoreMedium: RISK_SCORE_MEDIUM,
    riskScoreHigh: RISK_SCORE_HIGH,
  };
  const unfiltered = computeRiskResultUnfiltered(input);
  const spa = opts?.senderPolicyAddresses;
  const afterSender =
    spa && spa.blocklistEntries.length > 0
      ? applySenderPolicyFromAddresses(
          unfiltered,
          spa.blocklistEntries,
          spa.fromAddressNorm,
          spa.fromDomainNorm,
          spa.replyAddressNorm,
          spa.replyDomainNorm
        )
      : unfiltered;
  return applyThreatFilters(afterSender, opts?.disabledThreatCodes ?? new Set(), bands);
}
