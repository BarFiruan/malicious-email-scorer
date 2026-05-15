# Malicious Email Scorer (Gmail Add-on)

Heuristic Gmail add-on: when you open a message, it scores **phishing-style signals** (authentication headers, sender patterns, URLs, attachments, urgency language) and shows a **verdict card** in the sidebar. Scoring runs in **Google Apps Script** with **no ML**. **Optional** enrichment may call public APIs (DNS, Google Safe Browsing, VirusTotal, RDAP) when keys and quota allow — see [APIs used](#apis-used).

**Audience:** This README is written for **developers** deploying, configuring, and tuning the add-on.

## Prerequisites

- Node.js 18+
- A Google account with Gmail
- [`clasp`](https://github.com/google/clasp) authenticated to that account

## One-time setup

1. Install dependencies:

   ```bash
   npm install
   ```

2. Install clasp globally (optional) or use `npx clasp`:

   ```bash
   npm install -g @google/clasp
   clasp login
   ```

3. Create an Apps Script project and link this folder (from repo root):

   ```bash
   cp .clasp.json.example .clasp.json
   ```

   Either paste your **script ID** into `.clasp.json`, or create a new project:

   ```bash
   clasp create --type standalone --title "Malicious Email Scorer"
   ```

   Keep **`"rootDir": "addon-dist"`** in `.clasp.json`. Only that folder is uploaded so `clasp push` stays fast.

4. Build and push:

   ```bash
   npm run push
   ```

5. In [Apps Script](https://script.google.com/), open the project → **Deploy** → **Test deployments** → install the **test** add-on for your account.

6. Open [Gmail](https://mail.google.com/), open a message, and open the add-on from the right sidebar.

### Optional API keys (deployer only)

Keys are read from **Script properties** in the Apps Script project (**Project settings → Script properties**). There is **no in-add-on UI** to enter secrets — each deployment’s admin must set them.

| Property | Required | Purpose |
| -------- | -------- | ------- |
| `SAFE_BROWSING_API_KEY` | No | Google Safe Browsing v4 `threatMatches:find` on a sample of `https` links |
| `VIRUSTOTAL_API_KEY` | No | VirusTotal v3 URL submit + IP reports for links / public IPv4 hosts |

Do **not** commit key values to git.

When you add OAuth scopes or `urlFetchWhitelist` hosts, **reinstall** the test add-on (or accept the new consent prompt).

## Implemented features

| Area | Status |
| ---- | ------ |
| Auth header signals (SPF / DKIM / DMARC-style) | Yes — Gmail API FULL + RFC822 fallback |
| Sender / Reply-To heuristics | Yes |
| URL heuristics (unwrap redirectors, structural checks) | Yes |
| Attachment heuristics | Yes |
| User signal toggles (Settings) | Yes |
| Risk band presets (Lenient / Standard / Strict / Maximum) | Yes |
| Personal blocklist + block from Summary | Yes |
| Scan history (per From address, last 15 opens) | Yes |
| Optional DNS MX (From domain) | Yes — no key |
| Optional Safe Browsing | Yes — key |
| Optional VirusTotal (URLs + public IP) | Yes — key |
| Optional RDAP domain age (From domain) | Yes — no key |
| External HTTP budget (5 calls / open) | Yes |

## Architecture

```mermaid
flowchart TD
  trigger[Gmail: message open] --> code[onGmailMessageOpen / Code.ts]
  code --> cache{User cache hit?}
  cache -->|yes| replay[Replay card + prefs / blocklist]
  cache -->|no| snap[GmailMessageSnapshot]
  snap --> input[buildEmailInput]
  input --> enrich[runExternalEnrichment]
  enrich --> score[computeRiskResultUnfiltered]
  score --> policy[applySenderPolicy blocklist]
  policy --> filter[applyThreatFilters + risk bands]
  filter --> card[Card UI: Summary / Review / Blocklist / Settings]
  filter --> hist[appendScanHistory UserProperties]
  filter --> put[writeOpenResultCache ~6 min]
```

### Pipeline (detail)

1. Gmail opens a message → `onGmailMessageOpen` in `src/Code.ts`.
2. **Cache** (`CacheService`, key prefix `open_v5_`, ~6 minutes): on hit, replays a minimal payload and reapplies current user prefs/blocklist without re-fetching the message or re-running UrlFetch.
3. On miss: build **`GmailMessageSnapshot`** (bodies, attachments, auth headers via Advanced Gmail `users.messages.get` FULL, else RFC822 `getRawContent()`).
4. **`buildEmailInput`** → **`EmailInput`** (From/Reply-To, anchors from HTML, etc.).
5. **`runExternalEnrichment`** (bounded; see [External enrichment](#external-enrichment)) → attached to `EmailInput.enrichment`.
6. **`computeRiskResultUnfiltered`** → email + URL reasons; then **blocklist**, then **disabled signal toggles**, then **effective risk bands** (presets or legacy overrides).
7. **Card** tabs: Summary (message + signals + block actions), Review (reasons), Blocklist, Settings. Summary shows **External checks: N/5** when enrichment ran on that score.
8. **History**: append one row per `messageId` (max **15**) keyed by normalized **From** address.

Core logic lives under `src/core/` (unit-tested without Apps Script). `src/Code.ts` is the only layer that uses CardService / GmailApp / UrlFetchApp.

## APIs used

### OAuth scopes (`appsscript.json`)

| Scope | Use |
| ----- | --- |
| `gmail.addons.execute` | Run as Gmail add-on |
| `gmail.addons.current.message.readonly` | Read open message in add-on context |
| `gmail.readonly` | Advanced Gmail service `Gmail.Users.Messages.get` (FULL) for headers / MIME |

### UrlFetch hosts (`urlFetchWhitelist`)

Each row is a prefix allowed for `UrlFetchApp.fetch` (redirect targets must also be listed).

| Host prefix | Provider | Data sent |
| ----------- | -------- | --------- |
| `https://dns.google/` | Google Public DNS JSON | From domain name (MX lookup) |
| `https://safebrowsing.googleapis.com/` | Google Safe Browsing | Sample of `https` link URLs from the open message |
| `https://www.virustotal.com/` | VirusTotal v3 | Sample of `https` URLs and/or public IPv4 hosts from links |
| `https://rdap.org/` | RDAP bootstrap | From domain name (fallback TLDs) |
| `https://rdap.verisign.com/` | Verisign RDAP | From `.com` / `.net` domains |
| `https://rdap.publicinterestregistry.org/` | PIR RDAP | From `.org` domains |
| `https://rdap.nic.google/` | Google RDAP | From `.google` domains |

No separate backend service is used; all HTTP calls originate from Apps Script.

### External enrichment

Run order when budget and toggles allow:

1. From-domain **DNS MX** (`dns.google`)
2. **Safe Browsing** (batch of up to 10 `https` URLs)
3. **VirusTotal URLs** (up to 3 distinct `https` links)
4. **RDAP** registration date for From domain
5. **VirusTotal IP** (up to 2 public IPv4 hosts in link hrefs)

**Budget:** at most **5** HTTP requests per full live score (`ENRICHMENT_MAX_HTTP_CALLS` in `src/core/enrichment/enrichmentBudget.ts`). Later steps may return `skipped_budget`. Reopening a cached message does **not** repeat UrlFetch.

## Privacy and stored data

### What leaves the device

- **Google:** Gmail API / add-on scopes (open message only).
- **Third parties (optional):** only the hostnames/URLs/IP literals described above — never the full mailbox.

The add-on does **not** send message bodies to a custom backend.

### UserProperties (`MES_PREFS_V1`)

Per Gmail user, one JSON blob in `PropertiesService.getUserProperties()`:

| Field | Purpose |
| ----- | ------- |
| `disabledThreatCodes` | Signals turned off in Settings |
| `blocklistEntries` | Normalized blocklist (max **20** entries) |
| `riskBandPreset` | `lenient` / `standard` / `strict` / `maximum` |
| `riskScoreMediumOverride` / `riskScoreHighOverride` | Legacy numeric bands if no preset |
| `scanHistoryEvents` | Last **15** scans: `messageId`, `fromKey`, score, level, timestamp — **no subject/body** |

**Not stored in UserProperties:** full plain/HTML body, raw authentication header blob, or attachment bytes.

### Short-lived open cache (`CacheService`)

Prefix `open_v5_`, TTL **360 seconds**: redacted From/Reply-To display, subject, anchor list (capped), auth **summary** tokens, unfiltered score, enrichment snapshot, normalized addresses for blocklist replay. Used for fast tab switches and reopen — not a long-term store.

### How to clear user data

- **In the add-on:** remove blocklist entries on the Blocklist tab; change Settings as needed.
- **Full reset:** in Apps Script → **Project settings** → **User properties**, delete `MES_PREFS_V1` for the account (or reinstall the add-on and clear cache by waiting ~6 minutes / opening a new message).
- **Deployer keys:** remove or rotate Script properties in the Apps Script project.

## Scripts

| Command | Description |
| ------- | ----------- |
| `npm run build` | Copy `appsscript.json`, bundle `src/Code.ts` → `addon-dist/Code.js` |
| `npm run push` | Build + `clasp push --force` |
| `npm test` | Vitest on pure TS (`src/core/`, enrichment parsers, policy, scoring helpers) |
| `npm run test:watch` | Vitest watch mode |

Gmail UI and `Code.ts` card actions are **manual** test after deploy.

## Scoring (quick reference)

**Default code thresholds** (`emailScoringConfig.ts`): total weight **≥ 30** → suspicious, **≥ 60** → high.

**Settings presets** (`riskBandPresets.ts`) override those cutoffs:

| Preset | Suspicious (≥) | High (≥) |
| ------ | -------------- | -------- |
| Lenient | 44 | 78 |
| Standard | 30 | 60 |
| Strict | 22 | 45 |
| Maximum | 15 | 32 |

### Email-level rules (representative)

| Code | Typical meaning |
| ---- | ---------------- |
| `AUTH_SPF_FAIL` / `AUTH_DKIM_FAIL` / `AUTH_DMARC_FAIL` | Negative alignment in auth header blob |
| `AUTH_HEADERS_MISSING` | Auth blob missing — SPF/DKIM/DMARC rules skipped |
| `REPLY_TO_DOMAIN_MISMATCH` | Reply-To domain ≠ From domain |
| `DISPLAY_BRAND_ON_FREEMAIL` | Brand-like display name from consumer freemail |
| `URGENCY_LANGUAGE` / `CREDENTIAL_BAIT` | Phrase hits in subject/body |
| `ATTACHMENT_*` | Dangerous extension, macro Office, MIME mismatch |
| `FROM_DOMAIN_DNS_NX` / `FROM_DOMAIN_NO_MX` | DNS MX lookup on From domain |
| `FROM_DOMAIN_YOUNG_RDAP` | From domain registered within **90** days (RDAP) |
| `SAFE_BROWSING_URL_THREAT` | Safe Browsing hit on a link |
| `VT_URL_MALICIOUS` / `VT_IP_MALICIOUS` | VirusTotal malicious URL or public IP |
| `USER_BLOCKLIST` | From or Reply-To on blocklist (not toggleable) |

### URL-level rules (representative)

| Code | Typical meaning |
| ---- | ---------------- |
| `NOT_HTTPS` | Non-https scheme |
| `URL_USERINFO_TRICK` | `user:pass@` in URL |
| `RAW_IP_HOST` / `PRIVATE_OR_LOOPBACK_IP` | IPv4 literal host |
| `PUNYCODE_OR_IDN` | `xn--` in host |
| `DEEP_SUBDOMAIN` | Many hostname labels |
| `SUSPICIOUS_TLD` | TLD in abuse-prone set |
| `DOMAIN_TEXT_MISMATCH` | Link text domain ≠ href host |
| `URL_UNPARSEABLE` | Parse failed after unwrap |

**Tuning:** weights and phrase lists in `src/core/config/emailScoringConfig.ts` and `scoringConfig.ts` → `npm run build` / `npm run push`.

## Limitations

- **Heuristic false positives** — e.g. newsletters (`REPLY_TO_DOMAIN_MISMATCH`), marketing links (`DOMAIN_TEXT_MISMATCH`), legitimate young domains (`FROM_DOMAIN_YOUNG_RDAP`).
- **Auth headers** — sometimes missing from the Gmail API path; RFC822 fallback may still fail; then `AUTH_HEADERS_MISSING` and auth-fail rules are skipped.
- **Enrichment budget** — only **5** UrlFetch calls per live score; VT/RDAP may be skipped even when keys exist.
- **VirusTotal** — rate limits on free tiers; requires `VIRUSTOTAL_API_KEY`; URL and IP checks share the same key.
- **RDAP** — registration events vary by registry; uncommon TLDs may fall back to `rdap.org` or return no date.
- **UserProperties size** — Google limit **9 KiB** per property; blocklist capped at **20** entries, history at **15** rows.
- **Workspace policy** — admins can block `UrlFetch` or restrict allowed domains; enrichment degrades to skips/`unknown`.
- **Testing** — Vitest does not execute Apps Script; card UI and Gmail triggers need manual verification after `clasp push`.
- **Not a mail filter** — advisory sidebar only; does not move, delete, or report messages to Google.

## Why `addon-dist/`?

`clasp push` from the repo root tried to upload all of `node_modules/`. The build writes **two files** into `addon-dist/` and `.clasp.json` sets `"rootDir": "addon-dist"`.

## References

- [Extend the Gmail message UI](https://developers.google.com/workspace/add-ons/gmail/extending-message-ui)
- [Gmail add-on manifest](https://developers.google.com/apps-script/manifest/gmail-addons)
- [Apps Script UrlFetch whitelist](https://developers.google.com/apps-script/manifest/url-fetch-whitelist)
