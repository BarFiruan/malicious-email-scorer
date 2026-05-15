import { describe, expect, it } from 'vitest';
import { closestRiskBandPreset, isRiskBandPresetSlug } from '../src/core/config/riskBandPresets';

describe('riskBandPresets', () => {
  it('validates preset slugs', () => {
    expect(isRiskBandPresetSlug('standard')).toBe(true);
    expect(isRiskBandPresetSlug('bogus')).toBe(false);
  });

  it('closestRiskBandPreset picks nearest pair', () => {
    expect(closestRiskBandPreset(30, 60)).toBe('standard');
    expect(closestRiskBandPreset(15, 32)).toBe('maximum');
  });
});
