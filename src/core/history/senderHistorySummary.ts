/**
 * Scan-history copy for the Summary tab (Phase D, pure — no Apps Script APIs).
 *
 * Groups prior scans by normalized From mailbox (`fromKey` = e.g. alice@company.com).
 * No domain-wide grouping — avoids freemail false buckets and mixed senders on one host.
 */

export interface ScanHistoryEventRow {
  ts: number;
  messageId: string;
  fromKey: string;
  domain: string;
  score: number;
  level: string;
}

export interface SenderHistoryLineInput {
  events: readonly ScanHistoryEventRow[];
  currentMessageId: string;
  /** Normalized From address; history line is omitted when empty. */
  fromKey: string;
}

function capitalizeLevel(level: string): string {
  if (level === 'high') {
    return 'High risk';
  }
  if (level === 'suspicious') {
    return 'Suspicious';
  }
  return 'Safe';
}

function latestByTs(rows: readonly ScanHistoryEventRow[]): ScanHistoryEventRow | null {
  if (!rows.length) {
    return null;
  }
  let best = rows[0];
  for (let i = 1; i < rows.length; i++) {
    if (rows[i].ts > best.ts) {
      best = rows[i];
    }
  }
  return best;
}

/**
 * One-line sender context for the Summary card. Returns null when From could not be parsed.
 */
export function formatSenderHistoryLine(input: SenderHistoryLineInput): string | null {
  const fromKey = input.fromKey.trim();
  if (!fromKey) {
    return null;
  }

  const related = input.events.filter((e) => e.fromKey === fromKey);
  const others = related.filter((e) => e.messageId !== input.currentMessageId);

  if (related.length === 0) {
    return `First time this add-on has scored mail from ${fromKey}.`;
  }

  if (others.length === 0) {
    return 'This message was scored before; no other messages from this sender are in your history yet.';
  }

  const last = latestByTs(others);
  const n = others.length;
  const tail = last
    ? `; last was ${capitalizeLevel(last.level)} (score ${Math.round(last.score)})`
    : '';
  return `Seen ${n} other message${n === 1 ? '' : 's'} from ${fromKey} before${tail}.`;
}
