import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { ChatMessage } from '../src/stores/chat.ts';
import type { Peer } from '../src/stores/pool.ts';
import type { OuterLayerStatus } from '../src/transport/pool-transport-security.ts';
import { deliveryOf } from '../src/view-model/delivery.ts';
import { listPeople } from '../src/view-model/people.ts';
import { poolName, protectionOf, sendHold } from '../src/view-model/pool.ts';
import { dayTitle, previewText, transcriptRows } from '../src/view-model/transcript.ts';
import { waveformLevels } from '../src/utils/waveform.ts';

const NOON = new Date(2026, 4, 12, 12).getTime();
const MINUTE = 60_000;

function message(part: Partial<ChatMessage>): ChatMessage {
  return {
    id: Math.random().toString(36), senderID: 'robin', senderName: 'Robin', contentType: 'text', text: 'Hello', timestamp: NOON,
    reactions: {}, mentions: [], isEncrypted: true, isPrivate: false, ...part,
  };
}

function peer(peerId: string, displayName: string): Peer {
  return { peerId, displayName, publicKey: '', connectedAt: NOON, avatarEmoji: '🦊', avatarColorIndex: 1 };
}

test('messages one after the other from one person are one run, until time, day or a notice parts them', () => {
  const rows = transcriptRows([
    message({ timestamp: NOON - 24 * 60 * MINUTE }),
    message({}),
    message({ timestamp: NOON + MINUTE }),
    message({ timestamp: NOON + 20 * MINUTE }),
    message({ timestamp: NOON + 20 * MINUTE, contentType: 'system', senderID: 'system' }),
    message({ timestamp: NOON + 21 * MINUTE, senderID: 'sam' }),
  ]);
  assert.deepEqual(rows.map((row) => row.startsRun), [true, true, false, true, true, true]);
  assert.deepEqual(rows.map((row) => row.endsRun), [true, false, true, true, true, true]);
  assert.deepEqual(rows.map((row) => row.day !== null), [true, true, false, false, false, false]);
});

test('days are named as in the app', () => {
  assert.equal(dayTitle(NOON, NOON + MINUTE), 'Today');
  assert.equal(dayTitle(NOON - 24 * 60 * MINUTE, NOON), 'Yesterday');
  assert.match(dayTitle(NOON - 72 * 60 * MINUTE, NOON), /2026/);
});

test('a list says what a message is when it has no words', () => {
  assert.equal(previewText(message({ contentType: 'image', text: undefined })), 'Photo');
  assert.equal(previewText(message({ contentType: 'image', text: 'The lake' })), 'The lake');
  assert.equal(previewText(message({ contentType: 'voice', text: undefined })), 'Voice message');
  assert.equal(previewText(message({ contentType: 'poll', text: undefined, pollData: { question: 'When?', options: [], votes: {}, allowVoteChange: true } })), 'Poll: When?');
});

test("a pool's name is only shown if it is one", () => {
  const pool = { poolId: 'AB-12', name: 'pool-ab-12', hostPeerId: 'host', maxPeers: 8, currentPeers: 1 };
  assert.equal(poolName(pool), null);
  assert.equal(poolName({ ...pool, name: 'Pool' }), null);
  assert.equal(poolName({ ...pool, name: 'Game Night' }), 'Game Night');
  assert.equal(poolName(null), null);
});

test('only a pool that is protected is called encrypted', () => {
  assert.equal(protectionOf({ kind: 'protected', epoch: 1, excludedPeers: [] }).label, 'Encrypted');
  const others: (OuterLayerStatus | null)[] = [null, { kind: 'securing' }, { kind: 'hostNotProtected', legacyPeers: [] }, { kind: 'hostIdentityMismatch' }];
  for (const status of others) {
    assert.notEqual(protectionOf(status).tone, 'success');
    assert.notEqual(sendHold('connected', status), null);
  }
});

test('whoever left is still listed if they wrote privately, and a name used twice gets its key', () => {
  const people = listPeople({
    peers: [peer('me', 'Jo'), peer('aaaa1111', 'Robin'), peer('bbbb2222', 'Sam')],
    localPeerId: 'me',
    localName: 'Jo',
    hostPeerId: 'aaaa1111',
    privateMessages: { cccc3333dddd: [message({ senderID: 'cccc3333dddd', senderName: 'Sam' })], eeee4444: [] },
    unreadPrivate: { cccc3333dddd: 2 },
  });
  assert.deepEqual(people.map(({ peerId, isHere, isHost, unread }) => [peerId, isHere, isHost, unread]), [
    ['aaaa1111', true, true, 0], ['bbbb2222', true, false, 0], ['cccc3333dddd', false, false, 2],
  ]);
  assert.match(people[2]!.name, /cccc3333/);
});

test('a message held back is waiting, and lost once its seal is too old', () => {
  const own = { timestamp: NOON, isEncrypted: true };
  assert.equal(deliveryOf(own, [], null), null);
  assert.equal(deliveryOf(own, [{ from: NOON - MINUTE, to: null, sealsAtOnce: true }], null), 'waiting');
  assert.equal(deliveryOf(own, [{ from: NOON - MINUTE, to: NOON + MINUTE, sealsAtOnce: true }], null), null);
  assert.equal(deliveryOf(own, [{ from: NOON - MINUTE, to: NOON + 60 * MINUTE, sealsAtOnce: true }], null), 'failed');
  assert.equal(deliveryOf(own, [{ from: NOON - MINUTE, to: NOON + 60 * MINUTE, sealsAtOnce: false }], null), null);
});

test("a private message waits for the other's key, and is not sent if they leave before", () => {
  const own = { timestamp: NOON, isEncrypted: false };
  assert.equal(deliveryOf(own, [], { isHere: true, hasKey: false, lastKeyAt: 0 }), 'waiting');
  assert.equal(deliveryOf(own, [], { isHere: true, hasKey: true, lastKeyAt: NOON + MINUTE }), null);
  assert.equal(deliveryOf(own, [], { isHere: false, hasKey: false, lastKeyAt: 0 }), 'failed');
});

test('a waveform follows the loudness of the recording, and silence has none', () => {
  const samples = Float32Array.from({ length: 400 }, (_, index) => (index < 200 ? 0.1 : 0.5) * (index % 2 ? 1 : -1));
  const levels = waveformLevels(samples, 4);
  assert.deepEqual(levels.map((level) => Math.round(level * 10) / 10), [0.2, 0.2, 1, 1]);
  assert.deepEqual(waveformLevels(new Float32Array(400), 4), []);
  assert.deepEqual(waveformLevels(new Float32Array(2), 4), []);
});
