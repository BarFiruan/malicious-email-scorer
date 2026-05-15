import { describe, expect, it } from 'vitest';
import { unwrapRedirect } from '../src/core/scoring/unwrapRedirect';

describe('unwrapRedirect', () => {
  it('unwraps Google /url?q=…', () => {
    const wrapped =
      'https://www.google.com/url?q=' + encodeURIComponent('https://payments.example.com/invoice');
    expect(unwrapRedirect(wrapped)).toBe('https://payments.example.com/invoice');
  });

  it('unwraps Google /url?url=…', () => {
    const wrapped =
      'https://www.google.com/url?url=' + encodeURIComponent('https://news.example.org/path');
    expect(unwrapRedirect(wrapped)).toBe('https://news.example.org/path');
  });

  it('unwraps Facebook l.php?u=…', () => {
    const wrapped =
      'https://www.facebook.com/l.php?u=' + encodeURIComponent('https://landing.example.net/x');
    expect(unwrapRedirect(wrapped)).toBe('https://landing.example.net/x');
  });

  it('unwraps Outlook SafeLinks ?url=…', () => {
    const target = 'https://docs.example.com/file';
    const wrapped = `https://na01.safelinks.protection.outlook.com/?url=${encodeURIComponent(target)}&data=xyz`;
    expect(unwrapRedirect(wrapped)).toBe(target);
  });

  it('chains multiple hops (Google → Google)', () => {
    const inner = 'https://www.google.com/url?q=' + encodeURIComponent('https://final.example.com/');
    const outer = 'https://www.google.com/url?q=' + encodeURIComponent(inner);
    expect(unwrapRedirect(outer)).toBe('https://final.example.com/');
  });

  it('returns plain https URLs unchanged', () => {
    const u = 'https://example.com/path?x=1';
    expect(unwrapRedirect(u)).toBe(u);
  });

  it('returns non-URL strings unchanged', () => {
    expect(unwrapRedirect('not a url')).toBe('not a url');
  });
});
