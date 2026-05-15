import { describe, expect, it } from 'vitest';
import { formatSenderHistoryLine } from '../src/core/history/senderHistorySummary';

describe('formatSenderHistoryLine', () => {
  it('returns first-time copy when no prior rows for sender', () => {
    const line = formatSenderHistoryLine({
      events: [],
      currentMessageId: 'm2',
      fromKey: 'a@example.com',
    });
    expect(line).toContain('First time');
    expect(line).toContain('a@example.com');
  });

  it('counts only other messageIds for the same fromKey', () => {
    const line = formatSenderHistoryLine({
      events: [
        {
          ts: 1000,
          messageId: 'm1',
          fromKey: 'a@example.com',
          domain: 'example.com',
          score: 40,
          level: 'suspicious',
        },
      ],
      currentMessageId: 'm2',
      fromKey: 'a@example.com',
    });
    expect(line).toContain('1 other message');
    expect(line).toContain('a@example.com');
    expect(line).toContain('Suspicious');
  });

  it('does not count same messageId as other mail', () => {
    const line = formatSenderHistoryLine({
      events: [
        {
          ts: 1000,
          messageId: 'm1',
          fromKey: 'a@example.com',
          domain: 'example.com',
          score: 10,
          level: 'safe',
        },
      ],
      currentMessageId: 'm1',
      fromKey: 'a@example.com',
    });
    expect(line).toContain('scored before');
    expect(line).not.toMatch(/Seen \d+ other/);
  });

  it('returns null when fromKey is empty', () => {
    const line = formatSenderHistoryLine({
      events: [],
      currentMessageId: 'm1',
      fromKey: '',
    });
    expect(line).toBeNull();
  });
});
