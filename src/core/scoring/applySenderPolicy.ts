import { EMAIL_RULE_WEIGHTS } from '../config/emailScoringConfig';
import type { RiskResult, ScoreReason } from '../types';
import { buildSenderIdentities, listMatchesAnyIdentity, type SenderIdentity } from '../policy/senderListNormalize';

function sumWeights(reasons: ReadonlyArray<ScoreReason>): number {
  return reasons.reduce((s, r) => s + r.weight, 0);
}

function injectBlockReason(result: RiskResult): RiskResult {
  const blockReason: ScoreReason = {
    code: 'USER_BLOCKLIST',
    message: 'Sender (From or Reply-To) matches your personal blocklist.',
    weight: EMAIL_RULE_WEIGHTS.USER_BLOCKLIST,
  };
  const emailReasons = [...result.emailReasons, blockReason];
  const score = sumWeights(emailReasons) + sumWeights(result.urlReasons);
  return { ...result, emailReasons, urlReasons: result.urlReasons, score };
}

export interface SenderPolicyContext {
  blocklistEntries: readonly string[];
  identities: readonly SenderIdentity[];
}

/**
 * Blocklist match → append USER_BLOCKLIST. `applyThreatFilters` should run after this to refresh verdict level.
 */
export function applySenderPolicy(result: RiskResult, ctx: SenderPolicyContext | undefined): RiskResult {
  if (!ctx?.identities.length || !ctx.blocklistEntries.length) {
    return result;
  }
  if (listMatchesAnyIdentity(ctx.blocklistEntries, ctx.identities)) {
    return injectBlockReason(result);
  }
  return result;
}

/** Convenience: same as `applySenderPolicy` with `buildSenderIdentities` inputs. */
export function applySenderPolicyFromAddresses(
  result: RiskResult,
  blocklistEntries: readonly string[],
  fromAddressNorm: string,
  fromDomainNorm: string,
  replyAddressNorm: string,
  replyDomainNorm: string
): RiskResult {
  const identities = buildSenderIdentities(fromAddressNorm, fromDomainNorm, replyAddressNorm, replyDomainNorm);
  return applySenderPolicy(result, { blocklistEntries, identities });
}
