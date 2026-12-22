import type { ChatMessage } from '../stores/chat.ts';

/** How many messages are laid out at a time, as in the app. Someone asks for earlier ones. */
export const PAGE_SIZE = 200;

/** Messages from one person this close together read as one thought. */
const RUN_GAP_MS = 5 * 60_000;

export interface TranscriptRow {
  message: ChatMessage;
  /** Set on the first message of a day. */
  day: number | null;
  startsRun: boolean;
  endsRun: boolean;
}

function sameDay(a: number, b: number): boolean {
  return new Date(a).toDateString() === new Date(b).toDateString();
}

function continues(first: ChatMessage | undefined, second: ChatMessage | undefined): boolean {
  if (!first || !second || first.contentType === 'system' || second.contentType === 'system') return false;
  return first.senderID === second.senderID && sameDay(first.timestamp, second.timestamp) && second.timestamp - first.timestamp <= RUN_GAP_MS;
}

/** PoolChatTranscript.rows in the app. */
export function transcriptRows(messages: readonly ChatMessage[]): TranscriptRow[] {
  return messages.map((message, index) => {
    const previous = messages[index - 1];
    return {
      message,
      day: !previous || !sameDay(previous.timestamp, message.timestamp) ? message.timestamp : null,
      startsRun: !continues(previous, message),
      endsRun: !continues(message, messages[index + 1]),
    };
  });
}

export function dayTitle(timestamp: number, now = Date.now()): string {
  if (sameDay(timestamp, now)) return 'Today';
  const yesterday = new Date(now);
  yesterday.setDate(yesterday.getDate() - 1);
  if (sameDay(timestamp, yesterday.getTime())) return 'Yesterday';
  return new Date(timestamp).toLocaleDateString([], { day: 'numeric', month: 'short', year: 'numeric' });
}

export function messageTime(timestamp: number): string {
  return new Date(timestamp).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
}

/** What a list says about a message, in the app's words. */
export function previewText(message: ChatMessage): string {
  if (message.contentType === 'poll' && message.pollData) return `Poll: ${message.pollData.question}`;
  if (message.text) return message.text;
  if (message.emoji) return message.emoji;
  if (message.contentType === 'image') return 'Photo';
  if (message.contentType === 'voice') return 'Voice message';
  return 'New message';
}
