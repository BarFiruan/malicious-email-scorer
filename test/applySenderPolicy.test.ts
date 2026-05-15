import { describe, expect, it } from 'vitest';
import { applySenderPolicyFromAddresses } from '../src/core/scoring/applySenderPolicy';
import type { RiskResult } from '../src/core/types';

function baseRisk(): RiskResult {
  return {
    level: 'safe',
    score: 0,
    emailReasons: [
      { code: 'URGENCY_LANGUAGE', message: 'urgent', weight: 20 },
      { code: 'AUTH_SPF_FAIL', message: 'spf', weight: 45 },
    ],
    urlReasons: [{ code: 'NOT_HTTPS', message: 'http', weight: 10 }],
  };
}

describe('applySenderPolicyFromAddresses', () => {
  it('injects USER_BLOCKLIST when blocklist matches From', () => {
    const r = baseRisk();
    const out = applySenderPolicyFromAddresses(r, ['@evil.com'], 'x@evil.com', 'evil.com', '', '');
    expect(out.emailReasons.some((x) => x.code === 'USER_BLOCKLIST')).toBe(true);
    expect(out.score).toBeGreaterThan(r.score);
  });

  it('leaves score unchanged when blocklist is empty', () => {
    const r = baseRisk();
    const out = applySenderPolicyFromAddresses(r, [], 'x@evil.com', 'evil.com', '', '');
    expect(out).toEqual(r);
  });
});
