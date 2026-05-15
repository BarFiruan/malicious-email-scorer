/**
 * Derive short SPF/DKIM/DMARC-style tokens for cache-safe auth display (no full header blob).
 */

/** First match of each token type in the blob; order SPF · DKIM · DMARC. */
export function summarizeAuthenticationResults(raw: string | null): string | null {
  if (!raw?.trim()) {
    return null;
  }
  const t = raw;
  const pick = (re: RegExp): string | null => {
    const m = t.match(re);
    return m ? m[0].replace(/\s+/g, ' ') : null;
  };
  const parts = [
    pick(/\bspf=[^;\s)]+/i),
    pick(/\bdkim=[^;\s)]+/i),
    pick(/\bdmarc=[^;\s)]+/i),
  ].filter((s): s is string => Boolean(s));
  return parts.length ? parts.join(' · ') : null;
}
