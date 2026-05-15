import { describe, expect, it } from 'vitest';
import {
  buildSenderIdentities,
  domainMatchesSuffixRule,
  listMatchesAnyIdentity,
  parseSenderListRule,
  stripDotsEdges,
} from '../src/core/policy/senderListNormalize';

describe('stripDotsEdges', () => {
  it('lowercases and trims surrounding dots', () => {
    expect(stripDotsEdges(' .Example.COM. ')).toBe('example.com');
  });
});

describe('domainMatchesSuffixRule', () => {
  it('matches subdomains but not unrelated suffix', () => {
    expect(domainMatchesSuffixRule('mail.example.com', 'example.com')).toBe(true);
    expect(domainMatchesSuffixRule('example.com', 'example.com')).toBe(true);
    expect(domainMatchesSuffixRule('notexample.com', 'example.com')).toBe(false);
  });
});

describe('parseSenderListRule', () => {
  it('classifies @domain vs full email vs bare domain', () => {
    expect(parseSenderListRule('@Example.COM')).toEqual({ kind: 'domain', domain: 'example.com' });
    expect(parseSenderListRule('User@X.y')).toEqual({ kind: 'full', full: 'user@x.y' });
    expect(parseSenderListRule('phish.io')).toEqual({ kind: 'domain', domain: 'phish.io' });
  });
});

describe('listMatchesAnyIdentity', () => {
  it('matches @domain and bare domain against From identities', () => {
    const ids = buildSenderIdentities('a@example.com', 'example.com', '', '');
    expect(listMatchesAnyIdentity(['@example.com'], ids)).toBe(true);
    expect(listMatchesAnyIdentity(['example.com'], ids)).toBe(true);
    expect(listMatchesAnyIdentity(['a@example.com'], ids)).toBe(true);
    expect(listMatchesAnyIdentity(['b@example.com'], ids)).toBe(false);
    expect(listMatchesAnyIdentity(['other@notexample.com'], ids)).toBe(false);
  });

  it('matches reply identity', () => {
    const ids = buildSenderIdentities('a@safe.com', 'safe.com', 'evil@bad.com', 'bad.com');
    expect(listMatchesAnyIdentity(['bad.com'], ids)).toBe(true);
  });
});
