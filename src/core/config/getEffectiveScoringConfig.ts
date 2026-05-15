import { RISK_SCORE_HIGH, RISK_SCORE_MEDIUM } from './emailScoringConfig';
import { isRiskBandPresetSlug, RISK_BAND_PRESETS } from './riskBandPresets';

/** Verdict bands after merging code defaults with optional user prefs overrides (0–100). */
export interface EffectiveScoringBands {
  riskScoreMedium: number;
  riskScoreHigh: number;
}

/** Prefs fields read for scoring bands (avoid importing full MesPrefs from core). */
export interface MesPrefsScoringSlice {
  version: number;
  riskBandPreset?: string | null;
  riskScoreMediumOverride?: number | null;
  riskScoreHighOverride?: number | null;
}

function clamp01_100(n: number): number {
  return Math.min(100, Math.max(0, Math.round(n)));
}

/**
 * Effective medium/high thresholds: optional named preset wins; else legacy numeric overrides (0–100, medium ≤ high); else code defaults.
 */
export function getEffectiveScoringConfig(prefs: MesPrefsScoringSlice): EffectiveScoringBands {
  if (prefs.riskBandPreset && isRiskBandPresetSlug(prefs.riskBandPreset)) {
    const b = RISK_BAND_PRESETS[prefs.riskBandPreset];
    return { riskScoreMedium: b.riskScoreMedium, riskScoreHigh: b.riskScoreHigh };
  }
  let riskScoreMedium =
    prefs.riskScoreMediumOverride === null || prefs.riskScoreMediumOverride === undefined
      ? RISK_SCORE_MEDIUM
      : clamp01_100(prefs.riskScoreMediumOverride);
  let riskScoreHigh =
    prefs.riskScoreHighOverride === null || prefs.riskScoreHighOverride === undefined
      ? RISK_SCORE_HIGH
      : clamp01_100(prefs.riskScoreHighOverride);
  if (riskScoreMedium > riskScoreHigh) {
    riskScoreHigh = riskScoreMedium;
  }
  return { riskScoreMedium, riskScoreHigh };
}

export function riskLevelForScore(score: number, bands: EffectiveScoringBands): 'safe' | 'suspicious' | 'high' {
  if (score >= bands.riskScoreHigh) {
    return 'high';
  }
  if (score >= bands.riskScoreMedium) {
    return 'suspicious';
  }
  return 'safe';
}
