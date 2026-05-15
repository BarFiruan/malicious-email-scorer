import { describe, expect, it } from 'vitest';
import { getEffectiveScoringConfig, riskLevelForScore } from '../src/core/config/getEffectiveScoringConfig';
import { RISK_SCORE_HIGH, RISK_SCORE_MEDIUM } from '../src/core/config/emailScoringConfig';

describe('getEffectiveScoringConfig', () => {
  it('uses named preset when set (ignores legacy numeric overrides)', () => {
    const b = getEffectiveScoringConfig({
      version: 2,
      riskBandPreset: 'lenient',
      riskScoreMediumOverride: 5,
      riskScoreHighOverride: 10,
    });
    expect(b.riskScoreMedium).toBe(44);
    expect(b.riskScoreHigh).toBe(78);
  });

  it('strict preset matches table', () => {
    const b = getEffectiveScoringConfig({ version: 2, riskBandPreset: 'strict' });
    expect(b.riskScoreMedium).toBe(22);
    expect(b.riskScoreHigh).toBe(45);
  });

  it('applies clamped overrides and raises high when medium exceeds high', () => {
    const b = getEffectiveScoringConfig({
      version: 2,
      riskBandPreset: null,
      riskScoreMediumOverride: 5,
      riskScoreHighOverride: 99,
    });
    expect(b.riskScoreMedium).toBe(5);
    expect(b.riskScoreHigh).toBe(99);
  });

  it('uses code defaults when overrides are null', () => {
    const b = getEffectiveScoringConfig({
      version: 2,
      riskBandPreset: null,
      riskScoreMediumOverride: null,
      riskScoreHighOverride: null,
    });
    expect(b.riskScoreMedium).toBe(RISK_SCORE_MEDIUM);
    expect(b.riskScoreHigh).toBe(RISK_SCORE_HIGH);
  });

  it('bumps high to medium when only medium is above default high', () => {
    const b = getEffectiveScoringConfig({
      version: 2,
      riskBandPreset: null,
      riskScoreMediumOverride: 80,
      riskScoreHighOverride: null,
    });
    expect(b.riskScoreMedium).toBe(80);
    expect(b.riskScoreHigh).toBe(80);
  });
});

describe('riskLevelForScore', () => {
  it('classifies using supplied bands', () => {
    const bands = { riskScoreMedium: 10, riskScoreHigh: 20 };
    expect(riskLevelForScore(0, bands)).toBe('safe');
    expect(riskLevelForScore(15, bands)).toBe('suspicious');
    expect(riskLevelForScore(25, bands)).toBe('high');
  });
});
