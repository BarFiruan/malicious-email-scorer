import { describe, expect, it } from 'vitest';
import { formatEnrichmentBudgetLine } from '../src/core/enrichment/enrichmentBudget';

describe('formatEnrichmentBudgetLine', () => {
  it('formats spent and max', () => {
    expect(formatEnrichmentBudgetLine(2, 5)).toBe(
      'External checks: 2/5 network requests used for this score.'
    );
  });
});
