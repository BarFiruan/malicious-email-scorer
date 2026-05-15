import { describe, expect, it } from 'vitest';
import { applyThreatFilters } from '../src/core/scoring/applyThreatFilters';
import { computeRiskResultUnfiltered, scoreEmail } from '../src/core/scoring/scoreEmail';
import type { EmailInput } from '../src/core/types';

function minimalInput(over: Partial<EmailInput> = {}): EmailInput {
  return {
    subject: 'test',
    fromRaw: 'a@b.com',
    replyToRaw: '',
    from: {
      raw: 'a@b.com',
      displayName: null,
      address: 'a@b.com',
      localPart: 'a',
      domain: 'b.com',
    },
    replyTo: null,
    bodyText: 'urgent',
    bodyHtml: '<a href="http://evil.com">click</a>',
    anchors: [{ href: 'http://evil.com', text: 'click' }],
    attachments: [],
    authenticationResultsRaw: null,
    ...over,
  };
}

describe('computeRiskResultUnfiltered + applyThreatFilters', () => {
  it('matches scoreEmail for the same disabled set', () => {
    const input = minimalInput();
    const disabled = new Set<string>(['NOT_HTTPS']);
    const a = scoreEmail(input, { disabledThreatCodes: disabled });
    const b = applyThreatFilters(computeRiskResultUnfiltered(input), disabled);
    expect(b).toEqual(a);
  });

  it('replay from unfiltered matches scoreEmail after toggling a code off then on', () => {
    const input = minimalInput();
    const raw = computeRiskResultUnfiltered(input);
    const withUrlDisabled = applyThreatFilters(raw, new Set(['NOT_HTTPS']));
    const restored = applyThreatFilters(raw, new Set());
    expect(withUrlDisabled.score).toBeLessThan(raw.score);
    expect(restored).toEqual(raw);
    expect(restored).toEqual(scoreEmail(input, {}));
  });
});
