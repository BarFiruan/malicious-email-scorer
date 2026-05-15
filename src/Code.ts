/**
 * Gmail add-on entry (Apps Script boundary — CardService, Gmail, UrlFetch, storage).
 *
 * Pipeline: snapshot → optional enrichment (injected into `core/enrichment`) → score → card.
 * Only this file touches Google runtime globals; `src/core/` stays unit-testable in Node.
 *
 * @see https://developers.google.com/workspace/add-ons/gmail/extending-message-ui
 */

import { buildEmailInput } from './core/extraction/buildEmailInput';
import { getEffectiveScoringConfig, type EffectiveScoringBands } from './core/config/getEffectiveScoringConfig';
import {
  closestRiskBandPreset,
  isRiskBandPresetSlug,
  RISK_BAND_PRESET_ORDER,
  RISK_BAND_PRESETS,
  type RiskBandPresetSlug,
} from './core/config/riskBandPresets';
import { computeRiskResultUnfiltered } from './core/scoring/scoreEmail';
import { applySenderPolicyFromAddresses } from './core/scoring/applySenderPolicy';
import { applyThreatFilters } from './core/scoring/applyThreatFilters';
import { formatEnrichmentBudgetLine } from './core/enrichment/enrichmentBudget';
import { formatSenderHistoryLine } from './core/history/senderHistorySummary';
import type { EmailEnrichment } from './core/types';
import { normalizePolicyAddress, stripDotsEdges } from './core/policy/senderListNormalize';
import { scoreUrl } from './core/scoring/scoreUrl';
import { coerceToParsableUrl } from './core/scoring/parseHttpUrlLenient';
import { unwrapRedirect } from './core/scoring/unwrapRedirect';
import type { AnchorLink, EmailInput, GmailMessageSnapshot, RiskLevel, RiskResult, ScoreReason, UrlScoreResult } from './core/types';
import {
  authHeadersFromGmailPayload,
  type AuthHeaderFetchResult,
} from './core/gmail/authFromApiPayload';
import type { GmailPayloadPart } from './core/extraction/collectGmailPayloadHeaders';
import { extractAuthBlockFromRfc822 } from './core/extraction/extractAuthFromRfc822';
import {
  emptyEnrichmentFallback,
  runExternalEnrichment,
} from './core/enrichment/runExternalEnrichment';
import type { EnrichmentHttpRequest, EnrichmentRuntime } from './core/enrichment/enrichmentRuntime';
import {
  OPEN_RESULT_CACHE_PREFIX,
  OPEN_RESULT_CACHE_TTL_SEC,
  parseCachedOpenResultJson,
  serializeCachedOpenResult,
  type CachedOpenResult,
} from './core/cache/openResultCacheCodec';
import { gmailMessageToSnapshot } from './gmailSnapshot';
import { buildCachedOpenResult } from './buildCachedOpenResult';
import {
  addBlocklistEntries,
  appendScanHistoryIfNew,
  bindMesUserPropertyStore,
  getDisabledThreatSet,
  loadMesPrefs,
  removeBlocklistEntry,
  saveMesPrefs,
  type MesPrefsV2,
  type MesScanHistoryEventStub,
} from './mesUserPrefs';
import {
  ALL_THREAT_TOGGLE_CODES,
  THREAT_GROUP_ORDER,
  THREAT_TOGGLES,
  threatCategoryForCode,
  threatGroupFieldId,
} from './core/threatCatalog';
import { gmailApiPayloadToSnapshot } from './snapshotFromGmailApiPayload';

const MES_FN_ABOUT_SCORING = 'onMesAboutScoring';
const MES_FN_ABOUT_SCORING_CLOSE = 'onMesAboutScoringClose';
const MES_FN_BLOCK_SENDER = 'onMesBlockSender';
const MES_FN_REMOVE_BLOCKLIST = 'onMesRemoveBlocklistEntry';
const MES_BLOCKLIST_ENTRY_PARAM = 'mes_blk_entry';

function mesAboutScoringAction(): GoogleAppsScript.Card_Service.Action {
  return CardService.newAction().setFunctionName(MES_FN_ABOUT_SCORING);
}

function mesAboutScoringCloseAction(): GoogleAppsScript.Card_Service.Action {
  return CardService.newAction().setFunctionName(MES_FN_ABOUT_SCORING_CLOSE);
}

function mesBlockSenderAction(
  messageId: string,
  tab: string,
  entry: string
): GoogleAppsScript.Card_Service.Action {
  return CardService.newAction()
    .setFunctionName(MES_FN_BLOCK_SENDER)
    .setParameters({ mes_mid: messageId, mes_tab: tab, [MES_BLOCKLIST_ENTRY_PARAM]: entry });
}

function mesRemoveBlocklistAction(
  messageId: string,
  tab: string,
  entry: string
): GoogleAppsScript.Card_Service.Action {
  return CardService.newAction()
    .setFunctionName(MES_FN_REMOVE_BLOCKLIST)
    .setParameters({ mes_mid: messageId, mes_tab: tab, [MES_BLOCKLIST_ENTRY_PARAM]: entry });
}

// ── Apps Script I/O (single boundary for UrlFetch, cache, prefs, Gmail API) ───

/** Binds UserProperties before any prefs read in action handlers (not only the open trigger). */
function ensureMesRuntimeBound(): void {
  bindMesUserPropertyStore(PropertiesService.getUserProperties());
}

const MES_ENRICHMENT_RUNTIME: EnrichmentRuntime = {
  fetchHttp(url: string, opts?: EnrichmentHttpRequest): string | null {
    try {
      const r = UrlFetchApp.fetch(url, {
        muteHttpExceptions: true,
        followRedirects: true,
        method: (opts?.method ?? 'get') as GoogleAppsScript.URL_Fetch.HttpMethod,
        contentType: opts?.contentType,
        payload: opts?.payload,
        headers: opts?.headers,
      });
      const code = r.getResponseCode();
      // 429 still returns a body on VirusTotal rate-limit paths; treat as inconclusive, not hard fail.
      if (code !== 200 && code !== 429) {
        return null;
      }
      return r.getContentText();
    } catch {
      return null;
    }
  },
  getScriptProperty(key: string): string | null {
    try {
      return PropertiesService.getScriptProperties().getProperty(key);
    } catch {
      return null;
    }
  },
};

/**
 * Enrichment must never abort the open trigger — failed DNS/VT still leaves local heuristics (Rule 14).
 */
function runExternalEnrichmentSafe(
  input: EmailInput,
  disabledThreatCodes: ReadonlySet<string>
): EmailEnrichment {
  try {
    return runExternalEnrichment(input, {
      disabledThreatCodes,
      runtime: MES_ENRICHMENT_RUNTIME,
    });
  } catch {
    return emptyEnrichmentFallback();
  }
}

/** User cache replay: skip UrlFetch and Gmail body fetch when TTL entry is valid. */
function readOpenResultCache(messageId: string): CachedOpenResult | null {
  try {
    const raw = CacheService.getUserCache().get(OPEN_RESULT_CACHE_PREFIX + messageId);
    return parseCachedOpenResultJson(raw ?? null, messageId);
  } catch {
    return null;
  }
}

/** Drops oversize payloads silently — CacheService hard limit is ~100 KB per entry. */
function writeOpenResultCache(messageId: string, data: CachedOpenResult): void {
  try {
    const json = serializeCachedOpenResult(data, messageId);
    if (!json) {
      return;
    }
    CacheService.getUserCache().put(OPEN_RESULT_CACHE_PREFIX + messageId, json, OPEN_RESULT_CACHE_TTL_SEC);
  } catch {
    /* quota / INTERNAL — ignore */
  }
}

/** Prefer Advanced Gmail FULL payload so snapshot + auth share one round trip. */
function fetchAuthenticationHeaderBlock(messageId: string): AuthHeaderFetchResult {
  try {
    const res = Gmail.Users.Messages.get('me', messageId, { format: 'FULL' });
    const payload = (res?.payload as GmailPayloadPart | undefined) ?? null;
    const parsed = authHeadersFromGmailPayload(payload);
    return { block: parsed.block, hint: parsed.hint, payload };
  } catch (e) {
    return {
      block: null,
      hint: `Gmail API: ${e instanceof Error ? e.message : String(e)}`,
      payload: null,
    };
  }
}

/** Consumer Gmail sometimes omits API payload; raw MIME is expensive — use only as fallback. */
function fetchAuthFromRawMessage(message: GoogleAppsScript.Gmail.GmailMessage): AuthHeaderFetchResult {
  try {
    const raw = message.getRawContent();
    const block = extractAuthBlockFromRfc822(raw);
    if (block) {
      return { block, hint: 'via GmailMessage.getRawContent()', payload: null };
    }
    return {
      block: null,
      hint: 'getRawContent(): parsed header block but no auth lines',
      payload: null,
    };
  } catch (e) {
    return {
      block: null,
      hint: `getRawContent: ${e instanceof Error ? e.message : String(e)}`,
      payload: null,
    };
  }
}

/** Ellipsis for sidebar rows where Gmail does not scroll long single-line labels. */
function shorten(s: string, max: number): string {
  if (s.length <= max) {
    return s;
  }
  return `${s.slice(0, max - 1)}…`;
}

const MAX_SUSPECTED_LINK_ROWS = 50;
const ADDRESS_SNIP_MAX = 52;
/** Gmail widgets can clip very long strings; split subject across paragraphs. */
const SUBJECT_WIDGET_MAX_CHARS = 3200;
const TOP_SIGNALS_HTML_MAX = 3500;
const SUSPECTED_LINK_REASON_MSG_MAX = 220;
/** Carried on “Scoring settings” / Save so nested cards can refresh the correct message. */
const MES_MESSAGE_ID_PARAM = 'mes_mid';
/** Active main-card view for tab switching (`onMesTabSwitch`). */
const MES_TAB_PARAM = 'mes_tab';
const MES_SECURITY_PRESET_FIELD = 'mes_security_preset';
/** Same artwork as `addOns.common.logoUrl` (Material circular header, Gmail Contacts pattern). */
const MES_CARD_HEADER_ICON_URL =
  'https://www.gstatic.com/images/icons/material/system/2x/security_googblue_48dp.png';

type MesMainTab = 'summary' | 'full_review' | 'lists' | 'settings';

const MES_TAB_ORDER: readonly MesMainTab[] = ['summary', 'full_review', 'lists', 'settings'] as const;
const MES_TAB_LABEL: Record<MesMainTab, string> = {
  summary: 'Summary',
  full_review: 'Review',
  lists: 'Blocklist',
  settings: 'Settings',
};

interface OpenCardParams {
  messageId: string;
  risk: RiskResult;
  subject: string;
  attCount: number;
  anchors: AnchorLink[];
  addressesCompact: string;
  authCollapsedBody: string;
  /** Normalized From mailbox for per-message block actions. */
  fromAddressNorm: string;
  fromDomainNorm: string;
  /** Normalized Reply-To mailbox when present. */
  replyAddressNorm: string;
  /** e.g. "External checks: 2/5 network requests used for this score." */
  enrichmentBudgetLine: string | null;
}

function enrichmentBudgetLineFromEnrichment(e: EmailEnrichment | undefined): string | null {
  if (e?.httpCallsUsed === undefined || e?.httpCallsMax === undefined) {
    return null;
  }
  return formatEnrichmentBudgetLine(e.httpCallsUsed, e.httpCallsMax);
}

/** Card `TextParagraph` accepts a small HTML subset; escape user-controlled strings. */
function escapeCardHtml(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

/** Split long subjects so each card widget stays under typical Gmail limits. */
function splitSubjectForCardWidgets(raw: string, maxChunk: number): string[] {
  if (raw.length <= maxChunk) {
    return [raw];
  }
  const parts: string[] = [];
  for (let i = 0; i < raw.length; i += maxChunk) {
    parts.push(raw.slice(i, i + maxChunk));
  }
  return parts;
}

/** Anchors with positive URL score, worst first (for “Suspected links” section). */
function listSuspectedAnchors(input: EmailInput): Array<{
  anchor: AnchorLink;
  unwrapped: string;
  result: UrlScoreResult;
}> {
  const urlCache = new Map<string, UrlScoreResult>();
  return input.anchors
    .map((a) => {
      // Same key strategy as `scoreUrl` cache in `scoreEmail` (href + visible text).
      const key = `${a.href}\0${a.text}`;
      let result = urlCache.get(key);
      if (!result) {
        result = scoreUrl(a.href, a.text);
        urlCache.set(key, result);
      }
      return {
        anchor: a,
        unwrapped: coerceToParsableUrl(unwrapRedirect(a.href)),
        result,
      };
    })
    .filter((row) => row.result.score > 0)
    .sort((a, b) => b.result.score - a.result.score);
}

/** Lists scored links above zero; collapsible when many rows would dominate the card. */
function buildSuspectedLinksSection(input: EmailInput): GoogleAppsScript.Card_Service.CardSection {
  const suspected = listSuspectedAnchors(input);
  const shown = suspected.slice(0, MAX_SUSPECTED_LINK_ROWS);

  let section = CardService.newCardSection().setHeader(
    suspected.length === 0
      ? 'Suspected links'
      : `Suspected links (${suspected.length}${suspected.length > MAX_SUSPECTED_LINK_ROWS ? `, showing ${MAX_SUSPECTED_LINK_ROWS}` : ''})`
  );

  if (suspected.length >= 4) {
    section = section.setCollapsible(true).setNumUncollapsibleWidgets(1);
  }

  if (input.anchors.length === 0) {
    return section.addWidget(
      CardService.newTextParagraph().setText('No http(s) links were found in the HTML body.')
    );
  }

  if (suspected.length === 0) {
    return section.addWidget(
      CardService.newTextParagraph().setText(
        `Checked ${input.anchors.length} link(s); none scored above zero under the current URL rules.`
      )
    );
  }

  for (let i = 0; i < shown.length; i++) {
    const row = shown[i];
    const fires = row.result.reasons.filter((x) => x.weight > 0);
    const bullets = fires.length
      ? fires
          .map((f) => {
            const head = `  · ${f.code} +${f.weight}`;
            const msg = shorten(f.message, SUSPECTED_LINK_REASON_MSG_MAX).trim();
            return msg ? `${head}\n    ${escapeCardHtml(msg)}` : head;
          })
          .join('\n')
      : '  · (no rule hits)';
    const uw = escapeCardHtml(shorten(row.unwrapped, 120));
    const vis = escapeCardHtml(shorten(row.anchor.text || '(empty)', 76));
    const body = `→ ${uw}\n'${vis}'\n${bullets}`;
    section = section.addWidget(
      CardService.newDecoratedText()
        .setTopLabel(`#${i + 1} · ${row.result.score} pts`)
        .setText(body)
        .setWrapText(true)
    );
  }

  if (suspected.length > MAX_SUSPECTED_LINK_ROWS) {
    section = section.addWidget(
      CardService.newTextParagraph().setText(
        `…${suspected.length - MAX_SUSPECTED_LINK_ROWS} more suspected link(s) omitted to keep the card responsive.`
      )
    );
  }

  return section;
}

function riskLevelLabel(level: RiskLevel): string {
  if (level === 'high') {
    return 'High risk';
  }
  if (level === 'suspicious') {
    return 'Suspicious';
  }
  return 'Looks safe';
}

/** Colored verdict + score (`TextParagraph` / `DecoratedText` HTML; not supported on `CardHeader`). */
function verdictLineHtml(level: RiskLevel, score: number): string {
  const color = level === 'high' ? '#c62828' : level === 'suspicious' ? '#e65100' : '#2e7d32';
  const lab = escapeCardHtml(riskLevelLabel(level));
  const pts = score === 1 ? '1 pt' : `${score} pts`;
  return `<font color="${color}"><b>${lab}</b> · <b>${escapeCardHtml(pts)}</b></font>`;
}

/** Gmail Contacts–style card header: circular icon, add-on name, subject as subtitle. */
function buildMesCardHeader(subject: string): GoogleAppsScript.Card_Service.CardHeader {
  const subj = (subject || '(No subject)').trim();
  return CardService.newCardHeader()
    .setTitle('Email Scorer')
    .setSubtitle(shorten(subj, 120))
    .setImageStyle(CardService.ImageStyle.CIRCLE)
    .setImageUrl(MES_CARD_HEADER_ICON_URL)
    .setImageAltText('Email Scorer');
}

type SignalRow = ScoreReason & { src: 'Email' | 'Link' };

/** One scoring line (Email vs Link, code, weight, detail) for card HTML. */
function formatSignalRowHtml(x: SignalRow): string {
  const head = `• ${escapeCardHtml(x.src)} · ${escapeCardHtml(x.code)} (+${x.weight})`;
  const boldDetail = (raw: string) => {
    const t = raw.trim();
    if (!t) {
      return '';
    }
    const esc = escapeCardHtml(t).replace(/\n/g, '<br>');
    return `<b>${esc}</b>`;
  };
  const bracket = x.message.match(/^\[([^\]]*)\]\s*([\s\S]*)$/);
  if (bracket) {
    const hrefRaw = bracket[1].trim();
    const detail = bracket[2].trim();
    const hrefLine = escapeCardHtml(hrefRaw).replace(/\n/g, '<br>');
    const detailHtml = boldDetail(detail);
    return detailHtml ? `${head}<br>${hrefLine}<br>${detailHtml}` : `${head}<br>${hrefLine}`;
  }
  return `${head}<br>${boldDetail(x.message)}`;
}

/** Append one `DecoratedText` per category (same labels as scoring settings). */
function appendSignalsByCategory(
  section: GoogleAppsScript.Card_Service.CardSection,
  risk: RiskResult
): GoogleAppsScript.Card_Service.CardSection {
  const rows: SignalRow[] = [
    ...risk.emailReasons.map((x) => ({ ...x, src: 'Email' as const })),
    ...risk.urlReasons.map((x) => ({ ...x, src: 'Link' as const })),
  ];
  if (rows.length === 0) {
    return section.addWidget(
      CardService.newDecoratedText()
        .setTopLabel('Scoring signals')
        .setText('No scoring rules matched.')
        .setWrapText(true)
    );
  }

  const byCat = new Map<string, SignalRow[]>();
  for (const r of rows) {
    const g = threatCategoryForCode(r.code);
    const list = byCat.get(g) ?? [];
    list.push(r);
    byCat.set(g, list);
  }

  let out = section;
  for (const cat of THREAT_GROUP_ORDER) {
    const list = byCat.get(cat);
    if (!list?.length) {
      continue;
    }
    list.sort((a, b) => b.weight - a.weight);
    const html = shorten(list.map(formatSignalRowHtml).join('<br><br>'), TOP_SIGNALS_HTML_MAX);
    out = out.addWidget(CardService.newDecoratedText().setTopLabel(cat).setText(html).setWrapText(true));
  }

  const other = byCat.get('Other');
  if (other?.length) {
    other.sort((a, b) => b.weight - a.weight);
    const html = shorten(other.map(formatSignalRowHtml).join('<br><br>'), TOP_SIGNALS_HTML_MAX);
    out = out.addWidget(CardService.newDecoratedText().setTopLabel('Other').setText(html).setWrapText(true));
  }

  return out;
}

function parseMesMainTab(raw: string | undefined | null): MesMainTab {
  const x = (raw ?? 'summary').toLowerCase().replace(/-/g, '_');
  if (x === 'summary' || x === 'overview' || x === 'signals') {
    return 'summary';
  }
  if (x === 'full_review' || x === 'fullreview' || x === 'links' || x === 'auth' || x === 'review') {
    return 'full_review';
  }
  if (x === 'lists' || x === 'list' || x === 'blocklist') {
    return 'lists';
  }
  if (x === 'settings' || x === 'setting') {
    return 'settings';
  }
  return 'summary';
}

function readMesTabFromEvent(e: GoogleAppsScript.Addons.EventObject): MesMainTab {
  const p = (e.commonEventObject?.parameters ?? {}) as Record<string, string | undefined>;
  const tabParam = p[MES_TAB_PARAM] ?? p.mes_tab;
  if (tabParam != null && String(tabParam).length > 0) {
    return parseMesMainTab(tabParam);
  }
  const gridPick = p.grid_item_identifier ?? p.gridItemIdentifier;
  return parseMesMainTab(gridPick);
}

function mesTabSwitchAction(messageId: string, tab: MesMainTab): GoogleAppsScript.Card_Service.Action {
  return CardService.newAction()
    .setFunctionName('onMesTabSwitch')
    .setParameters({ [MES_MESSAGE_ID_PARAM]: messageId, [MES_TAB_PARAM]: tab });
}

function resolvePresetForRadioSelection(prefs: MesPrefsV2): RiskBandPresetSlug {
  const p = prefs.riskBandPreset;
  if (p && isRiskBandPresetSlug(p)) {
    return p;
  }
  const m = prefs.riskScoreMediumOverride;
  const h = prefs.riskScoreHighOverride;
  if (m !== null && m !== undefined && h !== null && h !== undefined) {
    return closestRiskBandPreset(m, h);
  }
  return 'standard';
}

const MES_PRESET_RADIO_LABELS: Record<RiskBandPresetSlug, string> = {
  lenient: 'Lenient — needs a higher score before Suspicious / High; fewer false alarms.',
  standard: 'Standard — balanced defaults (recommended for most inboxes).',
  strict: 'Strict — warns sooner; fewer misses, more noise.',
  maximum: 'Maximum — most sensitive; legitimate mail may look suspicious more often.',
};

/** One-row tab strip: `ButtonSet` wraps in the Gmail sidebar; `Grid` keeps four columns. */
function buildMesTabStripGrid(messageId: string, active: MesMainTab): GoogleAppsScript.Card_Service.Widget {
  const action = CardService.newAction()
    .setFunctionName('onMesTabSwitch')
    .setParameters({ [MES_MESSAGE_ID_PARAM]: messageId });
  let grid = CardService.newGrid().setNumColumns(4).setOnClickAction(action);
  for (const t of MES_TAB_ORDER) {
    const label = MES_TAB_LABEL[t];
    const title = t === active ? `· ${label}` : label;
    const item = CardService.newGridItem()
      .setIdentifier(t)
      .setTitle(title)
      .setTextAlignment(CardService.HorizontalAlignment.CENTER);
    grid = grid.addItem(item);
  }
  return grid;
}

/** Top chrome: colored verdict, horizontal tabs, divider. */
function buildCardChromeSection(
  messageId: string,
  activeTab: MesMainTab,
  risk: RiskResult
): GoogleAppsScript.Card_Service.CardSection {
  return CardService.newCardSection()
    .addWidget(CardService.newTextParagraph().setText(verdictLineHtml(risk.level, risk.score)))
    .addWidget(buildMesTabStripGrid(messageId, activeTab))
    .addWidget(CardService.newDivider());
}

function linkOnlyEmailInput(p: OpenCardParams): EmailInput {
  return {
    subject: p.subject,
    fromRaw: '',
    replyToRaw: '',
    from: {
      raw: '',
      displayName: null,
      address: '',
      localPart: '',
      domain: '',
    },
    replyTo: null,
    bodyText: '',
    bodyHtml: '',
    anchors: p.anchors,
    attachments: [],
    authenticationResultsRaw: null,
  };
}

function buildOverviewSection(p: OpenCardParams): GoogleAppsScript.Card_Service.CardSection {
  const { subject, attCount, addressesCompact } = p;
  const attCountLine =
    attCount === 0 ? '' : attCount === 1 ? '1 attachment' : `${attCount} attachments`;

  const historyLine = formatSenderHistoryLine({
    events: loadMesPrefs().scanHistoryEvents ?? [],
    currentMessageId: p.messageId,
    fromKey: p.fromAddressNorm,
  });

  const subjectRaw = subject || '(no subject)';
  const subjectParts = splitSubjectForCardWidgets(subjectRaw, SUBJECT_WIDGET_MAX_CHARS);

  let summarySection = CardService.newCardSection().setHeader('Message');
  if (historyLine) {
    summarySection = summarySection.addWidget(
      CardService.newDecoratedText().setTopLabel('Sender history').setText(historyLine).setWrapText(true)
    );
  }
  // Shown after live enrichment or cache replay — explains why VT/RDAP may be skipped (budget).
  if (p.enrichmentBudgetLine) {
    summarySection = summarySection.addWidget(
      CardService.newDecoratedText()
        .setTopLabel('External checks')
        .setText(p.enrichmentBudgetLine)
        .setWrapText(true)
    );
  }
  for (let i = 0; i < subjectParts.length; i++) {
    const html = escapeCardHtml(subjectParts[i]).replace(/\n/g, '<br>');
    const cont = i > 0 ? '<font color="#5f6368">Subject (continued)</font><br>' : '';
    const block = `${cont}${html}`;
    summarySection = summarySection.addWidget(CardService.newTextParagraph().setText(block));
  }

  summarySection = summarySection.addWidget(
    CardService.newDecoratedText()
      .setTopLabel('From / Reply-To')
      .setText(addressesCompact)
      .setWrapText(true)
  );

  if (attCountLine) {
    summarySection = summarySection.addWidget(
      CardService.newDecoratedText().setTopLabel('Attachments').setText(attCountLine).setWrapText(true)
    );
  }

  return summarySection;
}

interface BlockSenderCandidate {
  label: string;
  entry: string;
}

function blockSenderCandidates(p: OpenCardParams): BlockSenderCandidate[] {
  const out: BlockSenderCandidate[] = [];
  if (p.fromAddressNorm) {
    out.push({ label: 'From', entry: p.fromAddressNorm });
  }
  if (p.replyAddressNorm && p.replyAddressNorm !== p.fromAddressNorm) {
    out.push({ label: 'Reply-To', entry: p.replyAddressNorm });
  }
  return out;
}

/** Block associated From / Reply-To mailboxes from the open message (Summary tab). */
function buildBlockSenderActionsSection(
  messageId: string,
  p: OpenCardParams
): GoogleAppsScript.Card_Service.CardSection | null {
  const candidates = blockSenderCandidates(p);
  if (!candidates.length) {
    return null;
  }
  const blocked = new Set(loadMesPrefs().blocklistEntries ?? []);
  let section = CardService.newCardSection()
    .setHeader('Block sender')
    .addWidget(
      CardService.newTextParagraph().setText(
        'Add the address from this message to your personal blocklist. Future mail with the same address on From or Reply-To will score higher.'
      )
    );

  for (const c of candidates) {
    const display = shorten(c.entry, ADDRESS_SNIP_MAX);
    if (blocked.has(c.entry)) {
      section = section.addWidget(
        CardService.newDecoratedText()
          .setTopLabel(c.label)
          .setText(`${display}\nAlready on your blocklist.`)
          .setWrapText(true)
      );
      continue;
    }
    section = section
      .addWidget(
        CardService.newDecoratedText().setTopLabel(c.label).setText(display).setWrapText(true)
      )
      .addWidget(
        CardService.newButtonSet().addButton(
          CardService.newTextButton()
            .setText('Block this address')
            .setTextButtonStyle(CardService.TextButtonStyle.FILLED)
            .setBackgroundColor('#d93025')
            .setOnClickAction(mesBlockSenderAction(messageId, 'summary', c.entry))
        )
      );
  }
  return section;
}

function buildSignalsOnlySection(risk: RiskResult): GoogleAppsScript.Card_Service.CardSection {
  let s = CardService.newCardSection().setHeader('Signals');
  return appendSignalsByCategory(s, risk);
}

/** SPF / DKIM / DMARC / ARC blob for the Full review tab (not collapsed). */
function buildAuthSectionExpanded(authCollapsedBody: string): GoogleAppsScript.Card_Service.CardSection {
  return CardService.newCardSection()
    .setHeader('Authentication')
    .addWidget(
      CardService.newDecoratedText()
        .setTopLabel('SPF / DKIM / DMARC / ARC · Message ID')
        .setText(authCollapsedBody)
        .setWrapText(true)
    );
}

/** Suspected links + authentication + categorized threat rows (Full review tab). */
function appendFullReviewSections(
  builder: GoogleAppsScript.Card_Service.CardBuilder,
  p: OpenCardParams,
  risk: RiskResult
): GoogleAppsScript.Card_Service.CardBuilder {
  const threatSection = appendSignalsByCategory(
    CardService.newCardSection().setHeader('Threat breakdown'),
    risk
  );
  return builder
    .addSection(buildSuspectedLinksSection(linkOnlyEmailInput(p)))
    .addSection(buildAuthSectionExpanded(p.authCollapsedBody))
    .addSection(threatSection);
}

/** Inline settings form on the main card (Settings tab). */
function appendMesSettingsSections(
  builder: GoogleAppsScript.Card_Service.CardBuilder,
  messageId: string,
  returnTabAfterSave: MesMainTab
): void {
  const prefs = loadMesPrefs();
  const disabled = new Set(prefs.disabledThreatCodes ?? []);
  const saveAction = CardService.newAction()
    .setFunctionName('onMesSettingsSave')
    .setParameters({ [MES_MESSAGE_ID_PARAM]: messageId, [MES_TAB_PARAM]: returnTabAfterSave });

  builder.addSection(
    CardService.newCardSection()
      .setHeader('Signals to include')
      .addWidget(
        CardService.newTextParagraph().setText(
          'Stored only for your Google account. Uncheck a box to stop that signal from adding points. Checked = included in the score.'
        )
      )
  );

  for (const group of THREAT_GROUP_ORDER) {
    const items = THREAT_TOGGLES.filter((t) => t.group === group);
    if (!items.length) {
      continue;
    }
    let sel = CardService.newSelectionInput()
      .setType(CardService.SelectionInputType.CHECK_BOX)
      .setTitle(group)
      .setFieldName(threatGroupFieldId(group));
    for (const t of items) {
      sel = sel.addItem(t.userLabel, t.code, !disabled.has(t.code));
    }
    builder.addSection(CardService.newCardSection().addWidget(sel));
  }

  builder.addSection(
    CardService.newCardSection()
      .setHeader('Security / verdict sensitivity')
      .addWidget(
        CardService.newTextParagraph().setText(
          'Pick how quickly the total score crosses into Suspicious and High. This only changes the score cutoffs, not which signals run. Block senders from the Summary tab; view or remove them on the Blocklist tab.'
        )
      )
  );

  const selectedPreset = resolvePresetForRadioSelection(prefs);
  let presetRadio = CardService.newSelectionInput()
    .setType(CardService.SelectionInputType.RADIO_BUTTON)
    .setTitle('Threshold profile')
    .setFieldName(MES_SECURITY_PRESET_FIELD);
  for (const slug of RISK_BAND_PRESET_ORDER) {
    presetRadio = presetRadio.addItem(MES_PRESET_RADIO_LABELS[slug], slug, slug === selectedPreset);
  }
  builder.addSection(CardService.newCardSection().addWidget(presetRadio));

  builder.addSection(
    CardService.newCardSection().addWidget(
      CardService.newButtonSet()
        .addButton(
          CardService.newTextButton()
            .setText('Save')
            .setTextButtonStyle(CardService.TextButtonStyle.FILLED)
            .setBackgroundColor('#1a73e8')
            .setOnClickAction(saveAction)
        )
        .addButton(
          CardService.newTextButton()
            .setText('Cancel')
            .setTextButtonStyle(CardService.TextButtonStyle.TEXT)
            .setOnClickAction(mesTabSwitchAction(messageId, 'summary'))
        )
    )
  );
}

/** Blocklist tab: entries added from messages; remove one at a time. */
function appendMesListSections(builder: GoogleAppsScript.Card_Service.CardBuilder, messageId: string): void {
  const entries = loadMesPrefs().blocklistEntries ?? [];

  let section = CardService.newCardSection()
    .setHeader('Your blocklist')
    .addWidget(
      CardService.newTextParagraph().setText(
        'Addresses you blocked from open messages. Each entry applies when that exact mailbox appears on From or Reply-To. To add, open a message and use Block this address on the Summary tab.'
      )
    );

  if (!entries.length) {
    section = section.addWidget(
      CardService.newTextParagraph().setText('<i>No blocked senders yet.</i>')
    );
    builder.addSection(section);
    return;
  }

  for (const entry of entries) {
    section = section
      .addWidget(
        CardService.newDecoratedText()
          .setTopLabel('Blocked address')
          .setText(shorten(entry, ADDRESS_SNIP_MAX))
          .setWrapText(true)
      )
      .addWidget(
        CardService.newButtonSet().addButton(
          CardService.newTextButton()
            .setText('Remove from blocklist')
            .setOnClickAction(mesRemoveBlocklistAction(messageId, 'lists', entry))
        )
      );
  }
  builder.addSection(section);
}

/** Main message card: tab strip + one content panel per tab (CardService has no native tabs). */
function buildOpenCardFromAnalysis(
  p: OpenCardParams,
  activeTab: MesMainTab = 'summary'
): GoogleAppsScript.Card_Service.Card[] {
  const { messageId, risk } = p;

  const b = CardService.newCardBuilder()
    .setName('mes_main_card')
    .setHeader(buildMesCardHeader(p.subject))
    .addCardAction(CardService.newCardAction().setText('About scoring').setOnClickAction(mesAboutScoringAction()))
    .addSection(buildCardChromeSection(messageId, activeTab, risk));

  if (activeTab === 'summary') {
    let summaryBuilder = b.addSection(buildOverviewSection(p));
    const blockSec = buildBlockSenderActionsSection(messageId, p);
    if (blockSec) {
      summaryBuilder = summaryBuilder.addSection(blockSec);
    }
    return [summaryBuilder.addSection(buildSignalsOnlySection(risk)).build()];
  }
  if (activeTab === 'full_review') {
    return [appendFullReviewSections(b, p, risk).build()];
  }
  if (activeTab === 'lists') {
    appendMesListSections(b, messageId);
    return [b.build()];
  }
  if (activeTab === 'settings') {
    appendMesSettingsSections(b, messageId, 'settings');
    return [b.build()];
  }

  return [b.addSection(buildOverviewSection(p)).build()];
}

function mesFormStringList(e: GoogleAppsScript.Addons.EventObject, field: string): string[] {
  const cell = e.commonEventObject?.formInputs?.[field] as
    | { stringInputs?: { value?: string[] } }
    | { '': { stringInputs?: { value?: string[] } } }
    | undefined;
  if (!cell) {
    return [];
  }
  const v8 = (cell as { stringInputs?: { value?: string[] } }).stringInputs?.value;
  if (v8 && v8.length) {
    return v8.filter((s) => typeof s === 'string' && s.length > 0);
  }
  const legacy = (cell as { '': { stringInputs?: { value?: string[] } } })['']?.stringInputs?.value;
  return (legacy ?? []).filter((s) => typeof s === 'string' && s.length > 0);
}

function resolveMesMessageId(e: GoogleAppsScript.Addons.EventObject): string | null {
  const p = e.commonEventObject?.parameters;
  const fromAction = p?.[MES_MESSAGE_ID_PARAM]?.trim();
  if (fromAction) {
    return fromAction;
  }
  const g = (e as GoogleAppsScript.Addons.EventObject).gmail;
  return g?.messageId?.trim() ?? null;
}

function onMesSettingsSave(e: GoogleAppsScript.Addons.EventObject): GoogleAppsScript.Card_Service.ActionResponse {
  ensureMesRuntimeBound();
  const enabled = new Set<string>();
  for (const group of THREAT_GROUP_ORDER) {
    for (const v of mesFormStringList(e, threatGroupFieldId(group))) {
      enabled.add(v);
    }
  }
  const disabledThreatCodes = ALL_THREAT_TOGGLE_CODES.filter((c) => !enabled.has(c));

  const presetRaw = mesFormStringList(e, MES_SECURITY_PRESET_FIELD)[0] ?? '';
  const presetSlug: RiskBandPresetSlug = isRiskBandPresetSlug(presetRaw) ? presetRaw : 'standard';

  saveMesPrefs({
    disabledThreatCodes,
    riskBandPreset: presetSlug,
    riskScoreMediumOverride: null,
    riskScoreHighOverride: null,
  });

  const addon = e as GoogleAppsScript.Addons.EventObject;
  const messageId = resolveMesMessageId(e);
  const token = addon.gmail?.accessToken;
  const tab = parseMesMainTab(
    e.commonEventObject?.parameters?.[MES_TAB_PARAM] ?? e.commonEventObject?.parameters?.mes_tab
  );
  if (token && messageId) {
    try {
      GmailApp.setCurrentMessageAccessToken(token);
      const cards = buildScoringCardsForMessageId(messageId, tab);
      const main = cards[0];
      if (main) {
        return CardService.newActionResponseBuilder()
          .setNotification(CardService.newNotification().setText('Settings saved — score updated for this message.'))
          .setNavigation(CardService.newNavigation().updateCard(main))
          .build();
      }
    } catch {
      /* fall through */
    }
  }

  return CardService.newActionResponseBuilder()
    .setNotification(CardService.newNotification().setText('Settings saved.'))
    .build();
}

function mesRefreshMainCardResponse(
  e: GoogleAppsScript.Addons.EventObject,
  tab: MesMainTab,
  notificationText: string
): GoogleAppsScript.Card_Service.ActionResponse {
  const addon = e as GoogleAppsScript.Addons.EventObject;
  const messageId = resolveMesMessageId(e);
  const token = addon.gmail?.accessToken;
  if (token && messageId) {
    try {
      GmailApp.setCurrentMessageAccessToken(token);
      const main = buildScoringCardsForMessageId(messageId, tab)[0];
      if (main) {
        return CardService.newActionResponseBuilder()
          .setNotification(CardService.newNotification().setText(notificationText))
          .setNavigation(CardService.newNavigation().updateCard(main))
          .build();
      }
    } catch {
      /* fall through */
    }
  }
  return CardService.newActionResponseBuilder()
    .setNotification(CardService.newNotification().setText(notificationText))
    .build();
}

function onMesBlockSender(e: GoogleAppsScript.Addons.EventObject): GoogleAppsScript.Card_Service.ActionResponse {
  ensureMesRuntimeBound();
  const params = e.commonEventObject?.parameters ?? {};
  const entry = params[MES_BLOCKLIST_ENTRY_PARAM]?.trim() ?? '';
  if (!entry) {
    return CardService.newActionResponseBuilder()
      .setNotification(CardService.newNotification().setText('No address to block.'))
      .build();
  }
  addBlocklistEntries([entry]);
  const tab = parseMesMainTab(params[MES_TAB_PARAM] ?? params.mes_tab);
  return mesRefreshMainCardResponse(e, tab, 'Address added to your blocklist — score updated.');
}

function onMesRemoveBlocklistEntry(e: GoogleAppsScript.Addons.EventObject): GoogleAppsScript.Card_Service.ActionResponse {
  ensureMesRuntimeBound();
  const params = e.commonEventObject?.parameters ?? {};
  const entry = params[MES_BLOCKLIST_ENTRY_PARAM]?.trim() ?? '';
  if (!entry) {
    return CardService.newActionResponseBuilder()
      .setNotification(CardService.newNotification().setText('Nothing to remove.'))
      .build();
  }
  removeBlocklistEntry(entry);
  const tab = parseMesMainTab(params[MES_TAB_PARAM] ?? params.mes_tab);
  return mesRefreshMainCardResponse(e, tab, 'Removed from blocklist — score updated.');
}

function onMesSettingsCancel(e: GoogleAppsScript.Addons.EventObject): GoogleAppsScript.Card_Service.ActionResponse {
  const mid = resolveMesMessageId(e);
  const token = (e as GoogleAppsScript.Addons.EventObject).gmail?.accessToken;
  if (mid && token) {
    try {
      GmailApp.setCurrentMessageAccessToken(token);
      const main = buildScoringCardsForMessageId(mid, 'summary')[0];
      if (main) {
        return CardService.newActionResponseBuilder()
          .setNavigation(CardService.newNavigation().updateCard(main))
          .build();
      }
    } catch {
      /* fall through */
    }
  }
  return CardService.newActionResponseBuilder()
    .setNavigation(CardService.newNavigation().popCard())
    .build();
}

function openCardParamsFromLive(
  messageId: string,
  input: EmailInput,
  risk: RiskResult,
  authHeaders: string | null,
  authHint: string | null
): OpenCardParams {
  const fromLine = input.from.address
    ? `${input.from.displayName ? `"${input.from.displayName}" ` : ''}<${input.from.address}>`
    : input.fromRaw;

  const replyLine = input.replyTo?.address
    ? `${input.replyTo.displayName ? `"${input.replyTo.displayName}" ` : ''}<${input.replyTo.address}>`
    : input.replyToRaw.trim() || '(none)';

  const fromShort = shorten(fromLine, ADDRESS_SNIP_MAX);
  const replyShort = shorten(replyLine, ADDRESS_SNIP_MAX);
  const localLine = input.from.address
    ? shorten(`${input.from.localPart} @ ${input.from.domain}`, ADDRESS_SNIP_MAX)
    : '';
  const addressesCompact = localLine
    ? `From: ${fromShort}\n${localLine}\nReply-To: ${replyShort}`
    : `From: ${fromShort}\nReply-To: ${replyShort}`;

  const authBody = authHeaders
    ? authHeaders.length > 880
      ? `${authHeaders.slice(0, 880)}…`
      : authHeaders
    : `No authentication headers captured.\n${authHint ?? ''}`.trim();

  const authCollapsedBody = `${authBody}\n\n—\nMessage ID\n${messageId}`;

  return {
    messageId,
    risk,
    subject: input.subject || '',
    attCount: input.attachments.length,
    anchors: input.anchors,
    addressesCompact,
    authCollapsedBody,
    fromAddressNorm: normalizePolicyAddress(input.from.address),
    fromDomainNorm: stripDotsEdges(input.from.domain),
    replyAddressNorm: normalizePolicyAddress(input.replyTo?.address ?? ''),
    enrichmentBudgetLine: enrichmentBudgetLineFromEnrichment(input.enrichment),
  };
}

function openCardParamsFromCache(cached: CachedOpenResult, bands: EffectiveScoringBands): OpenCardParams {
  const prefs = loadMesPrefs();
  const afterSender = applySenderPolicyFromAddresses(
    cached.riskUnfiltered,
    prefs.blocklistEntries ?? [],
    cached.fromAddressNorm,
    cached.fromDomainNorm,
    cached.replyAddressNorm,
    cached.replyDomainNorm
  );
  const fromS = shorten(cached.fromDisplay, ADDRESS_SNIP_MAX);
  const replyS = shorten(cached.replyToDisplay, ADDRESS_SNIP_MAX);
  const addressesCompact = cached.fromLocalRedactedLine
    ? `From: ${fromS}\n${shorten(cached.fromLocalRedactedLine, ADDRESS_SNIP_MAX)}\nReply-To: ${replyS}`
    : `From: ${fromS}\nReply-To: ${replyS}`;

  const authHead =
    cached.authSummary ??
    'No SPF/DKIM/DMARC summary in cache (tokens were not extracted from the auth blob).';
  const authHintBlock = cached.authHint ? `\n${cached.authHint}` : '';
  const authCollapsedBody = `${authHead}${authHintBlock}\n\n—\nMessage ID\n${cached.messageId}`;

  return {
    messageId: cached.messageId,
    risk: applyThreatFilters(afterSender, getDisabledThreatSet(), bands),
    subject: cached.subject,
    attCount: cached.attCount,
    anchors: cached.anchors,
    addressesCompact,
    authCollapsedBody,
    fromAddressNorm: cached.fromAddressNorm,
    fromDomainNorm: cached.fromDomainNorm,
    replyAddressNorm: cached.replyAddressNorm,
    enrichmentBudgetLine: enrichmentBudgetLineFromEnrichment(cached.enrichment),
  };
}

function recordScanHistoryForMessage(
  messageId: string,
  fromAddressNorm: string,
  fromDomainNorm: string,
  risk: RiskResult
): void {
  const fromKey = fromAddressNorm.trim();
  if (!fromKey) {
    return;
  }
  const row: MesScanHistoryEventStub = {
    ts: Date.now(),
    messageId,
    fromKey,
    domain: fromDomainNorm.trim(),
    score: risk.score,
    level: risk.level,
  };
  appendScanHistoryIfNew(row);
}

interface GmailEventFragment {
  accessToken?: string;
  messageId?: string;
}

/**
 * Build the main scoring card(s) for the open thread message. Caller must have set
 * `GmailApp.setCurrentMessageAccessToken` when using the Gmail API path.
 */
function buildScoringCardsForMessageId(
  messageId: string,
  activeTab: MesMainTab = 'summary'
): GoogleAppsScript.Card_Service.Card[] {
  const prefs = loadMesPrefs();
  const bands = getEffectiveScoringConfig(prefs);
  const cached = readOpenResultCache(messageId);
  if (cached) {
    return buildOpenCardFromAnalysis(openCardParamsFromCache(cached, bands), activeTab);
  }

  let authHeaders: string | null = null;
  let authHint: string | null = null;

  const api = fetchAuthenticationHeaderBlock(messageId);
  authHeaders = api.block;
  authHint = api.hint;

  let snapshot: GmailMessageSnapshot;

  if (api.payload) {
    snapshot = gmailApiPayloadToSnapshot(api.payload, authHeaders);
  } else {
    const message = GmailApp.getMessageById(messageId);
    if (!authHeaders) {
      const raw = fetchAuthFromRawMessage(message);
      if (raw.block) {
        authHeaders = raw.block;
        authHint = raw.hint;
      } else if (raw.hint) {
        authHint = [authHint, raw.hint].filter(Boolean).join(' · ');
      }
    }
    snapshot = gmailMessageToSnapshot(message, authHeaders);
  }

  const baseInput = buildEmailInput(snapshot);
  const enrichment = runExternalEnrichmentSafe(baseInput, getDisabledThreatSet());
  const input: EmailInput = { ...baseInput, enrichment };
  const riskUnfiltered = computeRiskResultUnfiltered(input);
  const afterSender = applySenderPolicyFromAddresses(
    riskUnfiltered,
    prefs.blocklistEntries ?? [],
    normalizePolicyAddress(input.from.address),
    stripDotsEdges(input.from.domain),
    normalizePolicyAddress(input.replyTo?.address ?? ''),
    stripDotsEdges(input.replyTo?.domain ?? '')
  );
  const risk = applyThreatFilters(afterSender, getDisabledThreatSet(), bands);

  writeOpenResultCache(
    messageId,
    buildCachedOpenResult(messageId, input, riskUnfiltered, authHeaders, authHint, enrichment)
  );

  const cards = buildOpenCardFromAnalysis(
    openCardParamsFromLive(messageId, input, risk, authHeaders, authHint),
    activeTab
  );
  recordScanHistoryForMessage(
    messageId,
    normalizePolicyAddress(input.from.address),
    stripDotsEdges(input.from.domain),
    risk
  );
  return cards;
}

/** Error state: same card header as the scorer; body is plain detail text. */
function buildErrorCard(detail: string): GoogleAppsScript.Card_Service.Card {
  const body = escapeCardHtml(detail).replace(/\n/g, '<br>');
  return CardService.newCardBuilder()
    .setHeader(
      CardService.newCardHeader()
        .setTitle('Email Scorer')
        .setSubtitle('Could not score this message')
        .setImageStyle(CardService.ImageStyle.CIRCLE)
        .setImageUrl(MES_CARD_HEADER_ICON_URL)
        .setImageAltText('Email Scorer')
    )
    .addSection(CardService.newCardSection().addWidget(CardService.newTextParagraph().setText(body)))
    .build();
}

/** Overflow: short explanation of how scoring works (Phase A2 proof). */
function buildMesAboutScoringCard(): GoogleAppsScript.Card_Service.Card {
  const body =
    'Email Scorer uses local heuristics on the open message (auth headers, sender/reply-to, wording, attachments, links). Optional external checks (DNS, Safe Browsing, VirusTotal, RDAP) use at most 5 network requests per score when API keys are set in Script properties — later checks may be skipped if the budget is used up. Preferences and scan history do not store the full message body. Verdict cutoffs follow your security profile on Settings. Block senders from Summary; manage the list on Blocklist. To reset stored prefs, remove User property MES_PREFS_V1 in the Apps Script project or clear blocklist/history in the add-on.';
  return CardService.newCardBuilder()
    .addSection(
      CardService.newCardSection()
        .setHeader('About scoring')
        .addWidget(CardService.newTextParagraph().setText(body))
        .addWidget(
          CardService.newButtonSet().addButton(
            CardService.newTextButton().setText('Done').setOnClickAction(mesAboutScoringCloseAction())
          )
        )
    )
    .build();
}

function onMesAboutScoring(_e: GoogleAppsScript.Addons.EventObject): GoogleAppsScript.Card_Service.ActionResponse {
  void _e;
  return CardService.newActionResponseBuilder()
    .setNavigation(CardService.newNavigation().pushCard(buildMesAboutScoringCard()))
    .build();
}

function onMesAboutScoringClose(_e: GoogleAppsScript.Addons.EventObject): GoogleAppsScript.Card_Service.ActionResponse {
  void _e;
  return CardService.newActionResponseBuilder()
    .setNavigation(CardService.newNavigation().popCard())
    .build();
}

/** Tab switch: rebuild main card for the same message (uses cache when available). */
function onMesTabSwitch(e: GoogleAppsScript.Addons.EventObject): GoogleAppsScript.Card_Service.ActionResponse {
  ensureMesRuntimeBound();
  const tab = readMesTabFromEvent(e);
  const mid = resolveMesMessageId(e);
  const token = (e as GoogleAppsScript.Addons.EventObject).gmail?.accessToken;
  if (!mid || !token) {
    return CardService.newActionResponseBuilder()
      .setNotification(CardService.newNotification().setText('Missing message context.'))
      .build();
  }
  try {
    GmailApp.setCurrentMessageAccessToken(token);
    const cards = buildScoringCardsForMessageId(mid, tab);
    const main = cards[0];
    if (!main) {
      return CardService.newActionResponseBuilder()
        .setNotification(CardService.newNotification().setText('Could not build the card for this tab.'))
        .build();
    }
    return CardService.newActionResponseBuilder()
      .setNavigation(CardService.newNavigation().updateCard(main))
      .build();
  } catch {
    return CardService.newActionResponseBuilder()
      .setNotification(CardService.newNotification().setText('Could not switch tabs. Try closing and reopening the add-on.'))
      .build();
  }
}

/** Contextual open: synchronous — must finish scoring before return (no deferred card swap). */
function onGmailMessageOpen(e: { gmail?: GmailEventFragment }): GoogleAppsScript.Card_Service.Card[] {
  const gmail = e.gmail;
  if (!gmail?.accessToken || !gmail?.messageId) {
    return [buildErrorCard('Open an email to run this add-on.')];
  }

  try {
    ensureMesRuntimeBound();
    GmailApp.setCurrentMessageAccessToken(gmail.accessToken);
    return buildScoringCardsForMessageId(gmail.messageId);
  } catch (err) {
    const raw = err instanceof Error ? err.message : 'An unexpected error occurred.';
    const msg = shorten(raw, 500);
    return [buildErrorCard(msg)];
  }
}

(globalThis as unknown as { onGmailMessageOpen: typeof onGmailMessageOpen }).onGmailMessageOpen =
  onGmailMessageOpen;

const _mesG = globalThis as unknown as {
  onMesSettingsSave: typeof onMesSettingsSave;
  onMesBlockSender: typeof onMesBlockSender;
  onMesRemoveBlocklistEntry: typeof onMesRemoveBlocklistEntry;
  onMesSettingsCancel: typeof onMesSettingsCancel;
  onMesTabSwitch: typeof onMesTabSwitch;
  onMesAboutScoring: typeof onMesAboutScoring;
  onMesAboutScoringClose: typeof onMesAboutScoringClose;
};
_mesG.onMesSettingsSave = onMesSettingsSave;
_mesG.onMesBlockSender = onMesBlockSender;
_mesG.onMesRemoveBlocklistEntry = onMesRemoveBlocklistEntry;
_mesG.onMesSettingsCancel = onMesSettingsCancel;
_mesG.onMesTabSwitch = onMesTabSwitch;
_mesG.onMesAboutScoring = onMesAboutScoring;
_mesG.onMesAboutScoringClose = onMesAboutScoringClose;
