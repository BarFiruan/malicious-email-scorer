import { describe, expect, it } from 'vitest';
import {
  createEnrichmentBudget,
  enrichmentBudgetCanFetch,
  enrichmentBudgetConsume,
  ENRICHMENT_MAX_HTTP_CALLS,
} from '../src/core/enrichment/enrichmentBudget';

describe('enrichmentBudget', () => {
  it('defaults to five calls per open', () => {
    const b = createEnrichmentBudget();
    expect(b.maxCalls).toBe(ENRICHMENT_MAX_HTTP_CALLS);
    expect(b.spent).toBe(0);
  });

  it('consumes until exhausted', () => {
    const b = createEnrichmentBudget(2);
    expect(enrichmentBudgetConsume(b)).toBe(true);
    expect(enrichmentBudgetConsume(b)).toBe(true);
    expect(enrichmentBudgetConsume(b)).toBe(false);
    expect(b.spent).toBe(2);
    expect(enrichmentBudgetCanFetch(b)).toBe(false);
  });
});
