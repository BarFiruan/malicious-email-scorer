/** Normalization + matching for user blocklist entries (no scoring side effects). */

export function stripDotsEdges(s: string): string {
  let t = s.trim().toLowerCase();
  while (t.length > 0 && t[0] === '.') {
    t = t.slice(1);
  }
  while (t.length > 0 && t[t.length - 1] === '.') {
    t = t.slice(0, -1);
  }
  return t;
}

export function normalizePolicyAddress(address: string): string {
  return stripDotsEdges(address);
}

export function domainSuffixFromAddress(addressNorm: string): string {
  const at = addressNorm.lastIndexOf('@');
  if (at <= 0 || at === addressNorm.length - 1) {
    return '';
  }
  return stripDotsEdges(addressNorm.slice(at + 1));
}

/** `host` equals `rule` or is a proper subdomain (`*.rule`). */
export function domainMatchesSuffixRule(hostNorm: string, ruleDomainNorm: string): boolean {
  const h = stripDotsEdges(hostNorm);
  const e = stripDotsEdges(ruleDomainNorm);
  if (!h || !e) {
    return false;
  }
  if (h === e) {
    return true;
  }
  return h.endsWith('.' + e);
}

type ParsedRule =
  | { kind: 'full'; full: string }
  | { kind: 'domain'; domain: string };

export function parseSenderListRule(entryNorm: string): ParsedRule | null {
  const t = stripDotsEdges(entryNorm);
  if (!t.length) {
    return null;
  }
  if (t.startsWith('@')) {
    const d = stripDotsEdges(t.slice(1));
    return d ? { kind: 'domain', domain: d } : null;
  }
  if (t.includes('@')) {
    const at = t.lastIndexOf('@');
    const local = t.slice(0, at);
    const dom = stripDotsEdges(t.slice(at + 1));
    if (!local.length || !dom.length) {
      return null;
    }
    return { kind: 'full', full: `${local}@${dom}` };
  }
  return { kind: 'domain', domain: t };
}

export interface SenderIdentity {
  addressNorm: string;
  domainNorm: string;
}

function ruleMatchesIdentity(rule: ParsedRule, id: SenderIdentity): boolean {
  if (rule.kind === 'full') {
    if (!id.addressNorm) {
      return false;
    }
    return id.addressNorm === rule.full;
  }
  if (!id.domainNorm) {
    return false;
  }
  return domainMatchesSuffixRule(id.domainNorm, rule.domain);
}

export function listMatchesAnyIdentity(entries: readonly string[], identities: readonly SenderIdentity[]): boolean {
  if (!entries.length || !identities.length) {
    return false;
  }
  for (const raw of entries) {
    const parsed = parseSenderListRule(raw);
    if (!parsed) {
      continue;
    }
    for (const id of identities) {
      if (ruleMatchesIdentity(parsed, id)) {
        return true;
      }
    }
  }
  return false;
}

export function buildSenderIdentities(
  fromAddressNorm: string,
  fromDomainNorm: string,
  replyAddressNorm: string,
  replyDomainNorm: string
): SenderIdentity[] {
  const fa = normalizePolicyAddress(fromAddressNorm);
  const fd = stripDotsEdges(fromDomainNorm) || domainSuffixFromAddress(fa);
  const out: SenderIdentity[] = [{ addressNorm: fa, domainNorm: fd }];
  const ra = normalizePolicyAddress(replyAddressNorm);
  const rd = stripDotsEdges(replyDomainNorm) || domainSuffixFromAddress(ra);
  if (ra.length > 0 || rd.length > 0) {
    out.push({ addressNorm: ra, domainNorm: rd });
  }
  return out;
}
