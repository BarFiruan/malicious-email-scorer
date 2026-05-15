/**
 * Tunable caps for optional external enrichment (Phase E).
 *
 * Change limits here — not inside `runExternalEnrichment.ts` — so quota tuning stays in config.
 */

/** Safe Browsing `threatMatches:find` — one batched POST per open; more URLs = larger JSON body only. */
export const SAFE_BROWSING_MAX_URLS = 10;
