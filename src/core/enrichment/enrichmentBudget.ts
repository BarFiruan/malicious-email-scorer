/**
 * Per-open HTTP budget for external enrichment (Phase E1, pure — no UrlFetchApp).
 *
 * Caps UrlFetch volume so VT/RDAP/IP providers added in E2–E4 cannot stack unbounded
 * latency on a single Gmail open. Apps Script has no reliable per-request timeout;
 * call sites should still bound payload size and provider-specific URL counts.
 */

/**
 * Max enrichment `UrlFetch` calls per live score (DNS + SB + VT + RDAP + IP share this pool).
 * Exceeding it yields `skipped_budget` — local heuristics still run.
 */
export const ENRICHMENT_MAX_HTTP_CALLS = 5;

export interface EnrichmentBudget {
  readonly maxCalls: number;
  spent: number;
}

export function createEnrichmentBudget(maxCalls: number = ENRICHMENT_MAX_HTTP_CALLS): EnrichmentBudget {
  const n = Math.max(0, Math.floor(maxCalls));
  return { maxCalls: n, spent: 0 };
}

export function enrichmentBudgetCanFetch(budget: EnrichmentBudget): boolean {
  return budget.spent < budget.maxCalls;
}

/** Reserves one call slot; returns false when the budget is exhausted. */
export function enrichmentBudgetConsume(budget: EnrichmentBudget): boolean {
  if (!enrichmentBudgetCanFetch(budget)) {
    return false;
  }
  budget.spent += 1;
  return true;
}

/** Summary-tab copy after a live score (or cache replay with stored counts). */
export function formatEnrichmentBudgetLine(spent: number, max: number): string {
  const s = Math.max(0, Math.floor(spent));
  const m = Math.max(0, Math.floor(max));
  return `External checks: ${s}/${m} network requests used for this score.`;
}
