import { RISK_SCORE_HIGH, RISK_SCORE_MEDIUM } from '../config/emailScoringConfig';
import type { EffectiveScoringBands } from '../config/getEffectiveScoringConfig';
import { riskLevelForScore } from '../config/getEffectiveScoringConfig';
import type { RiskResult, ScoreReason } from '../types';

const DEFAULT_BANDS: EffectiveScoringBands = {
  riskScoreMedium: RISK_SCORE_MEDIUM,
  riskScoreHigh: RISK_SCORE_HIGH,
};

function sumWeights(reasons: ReadonlyArray<ScoreReason>): number {
  return reasons.reduce((s, r) => s + r.weight, 0);
}

/**
 * Drop reasons whose codes the user disabled, then recompute total score and verdict level.
 */
export function applyThreatFilters(
  result: RiskResult,
  disabledCodes: ReadonlySet<string>,
  bands: EffectiveScoringBands = DEFAULT_BANDS
): RiskResult {
  if (!disabledCodes.size) {
    const score = sumWeights(result.emailReasons) + sumWeights(result.urlReasons);
    const level = riskLevelForScore(score, bands);
    if (level === result.level && score === result.score) {
      return result;
    }
    return { ...result, level, score };
  }
  const emailReasons = result.emailReasons.filter((r) => !disabledCodes.has(r.code));
  const urlReasons = result.urlReasons.filter((r) => !disabledCodes.has(r.code));
  const score = sumWeights(emailReasons) + sumWeights(urlReasons);
  const level = riskLevelForScore(score, bands);

  return { level, score, emailReasons, urlReasons };
}
