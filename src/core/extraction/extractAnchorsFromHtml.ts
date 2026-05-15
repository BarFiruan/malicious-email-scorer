/**
 * Parse HTML body for `<a href>` targets passed into URL scoring (`scoreUrl`).
 * Only http(s) links; skips non-navigable schemes and caps input size before DOM parse.
 */

import { parse } from 'node-html-parser';

import type { AnchorLink } from '../types';

/** Not scored as web URLs (mailto / script / inline images / same-page fragments). */
const SKIP = /^(mailto:|javascript:|cid:|#)/i;

/** Limit HTML size before DOM parse (crafted multi‑MB bodies). */
const MAX_HTML_BYTES = 500_000;

/** Collect http(s) anchors with visible text (dedupe by href, first wins). */
export function extractAnchorsFromHtml(html: string): AnchorLink[] {
  if (!html || !html.trim()) {
    return [];
  }
  const safe = html.length > MAX_HTML_BYTES ? html.slice(0, MAX_HTML_BYTES) : html;
  const root = parse(safe, { lowerCaseTagName: true });
  const out: AnchorLink[] = [];
  const seen = new Set<string>();

  for (const a of root.querySelectorAll('a')) {
    const href = a.getAttribute('href');
    if (!href) {
      continue;
    }
    const t = href.trim();
    if (!t || SKIP.test(t)) {
      continue;
    }
    // Phase-3 heuristics assume a normal web origin; ftp/file/data/etc. are out of scope.
    if (!/^https?:\/\//i.test(t)) {
      continue;
    }
    if (seen.has(t)) {
      continue;
    }
    seen.add(t);
    const text = (a.textContent ?? '').replace(/\s+/g, ' ').trim();
    out.push({ href: t, text });
  }
  return out;
}
