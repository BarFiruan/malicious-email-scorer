/**
 * Injected I/O contracts for `runExternalEnrichment` (extraction layer, pure).
 *
 * Keeps UrlFetch and Script-property reads in `Code.ts` so enrichment logic unit-tests
 * with stub `fetchHttp` / `getScriptProperty` implementations.
 */

export interface EnrichmentHttpRequest {
  method?: 'get' | 'post';
  contentType?: string;
  payload?: string;
  headers?: Record<string, string>;
}

/** Null means network/HTTP failure; orchestrator maps to `unknown` verdicts. */
export type EnrichmentFetchHttp = (url: string, opts?: EnrichmentHttpRequest) => string | null;

export type EnrichmentGetScriptProperty = (key: string) => string | null;

export interface EnrichmentRuntime {
  fetchHttp: EnrichmentFetchHttp;
  getScriptProperty: EnrichmentGetScriptProperty;
}
