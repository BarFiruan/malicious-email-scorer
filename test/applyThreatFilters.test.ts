import { describe, expect, it } from 'vitest';
import { applyThreatFilters } from '../src/core/scoring/applyThreatFilters';
import type { RiskResult } from '../src/core/types';

describe('applyThreatFilters', () => {
  it('returns same result when nothing disabled', () => {
    const r: RiskResult = {
      level: 'suspicious',
      score: 40,
      emailReasons: [{ code: 'URGENCY_LANGUAGE', message: 'x', weight: 20 }],
      urlReasons: [{ code: 'NOT_HTTPS', message: 'y', weight: 20 }],
    };
    expect(applyThreatFilters(r, new Set())).toEqual(r);
  });

  it('uses custom verdict bands when provided', () => {
    const r: RiskResult = {
      level: 'safe',
      score: 15,
      emailReasons: [{ code: 'URGENCY_LANGUAGE', message: 'x', weight: 15 }],
      urlReasons: [],
    };
    const bands = { riskScoreMedium: 10, riskScoreHigh: 20 };
    const out = applyThreatFilters(r, new Set(), bands);
    expect(out.score).toBe(15);
    expect(out.level).toBe('suspicious');
  });

  it('drops disabled codes and recomputes score and level', () => {
    const r: RiskResult = {
      level: 'high',
      score: 80,
      emailReasons: [
        { code: 'URGENCY_LANGUAGE', message: 'x', weight: 20 },
        { code: 'CREDENTIAL_BAIT', message: 'y', weight: 22 },
      ],
      urlReasons: [{ code: 'NOT_HTTPS', message: 'z', weight: 38 }],
    };
    const out = applyThreatFilters(r, new Set(['NOT_HTTPS', 'CREDENTIAL_BAIT']));
    expect(out.urlReasons).toHaveLength(0);
    expect(out.emailReasons).toHaveLength(1);
    expect(out.score).toBe(20);
    expect(out.level).toBe('safe');
  });
});
