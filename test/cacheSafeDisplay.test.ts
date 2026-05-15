import { describe, expect, it } from 'vitest';
import { summarizeAuthenticationResults } from '../src/core/cache/authSummaryForCache';
import { redactEmailLocalPartsInLine } from '../src/core/cache/redactEmailLine';

describe('redactEmailLocalPartsInLine', () => {
  it('masks local part in angle-bracket address', () => {
    expect(redactEmailLocalPartsInLine('"PayPal" <user@gmail.com>')).toMatch(/<u\*\*\*@gmail\.com>/);
  });

  it('leaves (none) alone', () => {
    expect(redactEmailLocalPartsInLine('(none)')).toBe('(none)');
  });
});

describe('summarizeAuthenticationResults', () => {
  it('extracts spf/dkim/dmarc tokens', () => {
    const raw =
      'mx.google.com; dkim=pass header.i=@corp.com; spf=pass (google.com: ...) smtp.mailfrom=corp.com; dmarc=pass action=none header.from=corp.com';
    const s = summarizeAuthenticationResults(raw);
    expect(s).toContain('spf=pass');
    expect(s).toContain('dkim=pass');
    expect(s).toContain('dmarc=pass');
  });

  it('returns null for empty input', () => {
    expect(summarizeAuthenticationResults(null)).toBeNull();
    expect(summarizeAuthenticationResults('   ')).toBeNull();
  });
});
