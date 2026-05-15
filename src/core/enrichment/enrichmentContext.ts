/**
 * Inputs for orchestrating external enrichment (Phase E1).
 *
 * Provider order when budget allows: DNS MX → Safe Browsing → VT URLs → RDAP → VT IP.
 */

import type { EmailInput } from '../types';
import { createEnrichmentBudget, type EnrichmentBudget } from './enrichmentBudget';

export interface EnrichmentRunOptions {
  /** When a provider's scoring codes are all disabled, its HTTP lookup is skipped. */
  disabledThreatCodes?: ReadonlySet<string>;
  budget?: EnrichmentBudget;
}

export interface EnrichmentContext {
  input: EmailInput;
  disabledThreatCodes: ReadonlySet<string>;
  budget: EnrichmentBudget;
}

export function buildEnrichmentContext(
  input: EmailInput,
  opts?: EnrichmentRunOptions
): EnrichmentContext {
  return {
    input,
    disabledThreatCodes: opts?.disabledThreatCodes ?? new Set(),
    budget: opts?.budget ?? createEnrichmentBudget(),
  };
}

/** One DNS MX query serves both NX and no-MX rules — skip only when both toggles are off. */
export function shouldRunFromDomainMxLookup(disabled: ReadonlySet<string>): boolean {
  return !disabled.has('FROM_DOMAIN_DNS_NX') || !disabled.has('FROM_DOMAIN_NO_MX');
}

export function shouldRunSafeBrowsingLookup(disabled: ReadonlySet<string>): boolean {
  return !disabled.has('SAFE_BROWSING_URL_THREAT');
}

export function shouldRunVirusTotalLookup(disabled: ReadonlySet<string>): boolean {
  return !disabled.has('VT_URL_MALICIOUS');
}

export function shouldRunRdapFromDomainLookup(disabled: ReadonlySet<string>): boolean {
  return !disabled.has('FROM_DOMAIN_YOUNG_RDAP');
}

export function shouldRunVirusTotalIpLookup(disabled: ReadonlySet<string>): boolean {
  return !disabled.has('VT_IP_MALICIOUS');
}
