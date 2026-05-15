/**
 * Four fixed “security” profiles for verdict bands (suspicious / high score cutoffs).
 * Stored in prefs as `riskBandPreset`; legacy numeric overrides apply only when preset is absent.
 */

export const RISK_BAND_PRESETS = {
  lenient: { riskScoreMedium: 44, riskScoreHigh: 78 },
  standard: { riskScoreMedium: 30, riskScoreHigh: 60 },
  strict: { riskScoreMedium: 22, riskScoreHigh: 45 },
  maximum: { riskScoreMedium: 15, riskScoreHigh: 32 },
} as const;

export type RiskBandPresetSlug = keyof typeof RISK_BAND_PRESETS;

export const RISK_BAND_PRESET_ORDER: readonly RiskBandPresetSlug[] = ['lenient', 'standard', 'strict', 'maximum'];

export function isRiskBandPresetSlug(s: string): s is RiskBandPresetSlug {
  return Object.prototype.hasOwnProperty.call(RISK_BAND_PRESETS, s);
}

/** When prefs have no preset but legacy numeric overrides, pick closest preset for UI selection. */
export function closestRiskBandPreset(medium: number, high: number): RiskBandPresetSlug {
  let best: RiskBandPresetSlug = 'standard';
  let bestScore = Infinity;
  for (const slug of RISK_BAND_PRESET_ORDER) {
    const b = RISK_BAND_PRESETS[slug];
    const d = Math.abs(b.riskScoreMedium - medium) + Math.abs(b.riskScoreHigh - high);
    if (d < bestScore) {
      bestScore = d;
      best = slug;
    }
  }
  return best;
}
