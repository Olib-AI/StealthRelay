import test from 'node:test';
import assert from 'node:assert/strict';
import { EMPTY_DRAFT, openConversation, useChatStore, type ChatMessage } from '../src/stores/chat.ts';
import { fitJpeg, MAX_MEDIA_BASE64, VOICE_BITS_PER_SECOND } from '../src/utils/media-size.ts';
import { voiceMimeType } from '../src/utils/voice-format.ts';

test('what is written for one person does not stand ready in another chat', () => {
  const { setDraft, setCurrentView, setSelectedPrivatePeerId, clearMessages, reset } = useChatStore.getState();
  const open = () => useChatStore.getState().drafts[openConversation(useChatStore.getState())] ?? EMPTY_DRAFT;
  reset();
  setCurrentView('private');
  setSelectedPrivatePeerId('anna');
  setDraft(openConversation(useChatStore.getState()), { text: 'only for Anna' });
  setDraft(openConversation(useChatStore.getState()), { replyingTo: { id: '1', text: 'a private line' } as ChatMessage });

  setCurrentView('group');
  assert.deepEqual(open(), EMPTY_DRAFT);
  setCurrentView('private');
  setSelectedPrivatePeerId('ben');
  assert.deepEqual(open(), EMPTY_DRAFT);

  setSelectedPrivatePeerId('anna');
  assert.equal(open().text, 'only for Anna', 'and it is still there on coming back');
  assert.equal(open().replyingTo?.id, '1');

  clearMessages();
  assert.equal(open().text, 'only for Anna');
  assert.equal(open().replyingTo, null, 'the message it answered is gone');
  reset();
  assert.deepEqual(useChatStore.getState().drafts, {}, 'nothing stays after leaving the pool');
});

test('a picture is made smaller until it fits, and only then sent', () => {
  // As large as 1920 x 1920 of noise: about 6 bits a pixel at the best quality.
  const sizeOf = (scale: number, quality: number) => Math.round(1920 * 1920 * scale * scale * quality);
  const sent = fitJpeg((scale, quality) => 'x'.repeat(sizeOf(scale, quality)));
  assert.ok(sent && sent.length <= MAX_MEDIA_BASE64 && sent.length > MAX_MEDIA_BASE64 / 3, String(sent?.length));
  assert.equal(fitJpeg(() => 'fits'), 'fits');
  assert.equal(fitJpeg(() => 'x'.repeat(MAX_MEDIA_BASE64 + 1)), null);
  assert.equal(fitJpeg(() => ''), null, 'a browser that cannot encode it');
});

test('the app takes what this sends', () => {
  const layer = (text: string) => Buffer.from(JSON.stringify({ d: text }).replaceAll('/', '\\/')).toString('base64');
  // Before 1.7.0 the app takes messages of up to 1 MiB.
  assert.ok(layer(layer('/'.repeat(MAX_MEDIA_BASE64 / 32) + 'x'.repeat(MAX_MEDIA_BASE64 * 31 / 32))).length < 1024 * 1024);
  assert.ok((VOICE_BITS_PER_SECOND / 8) * 60 * 4 / 3 < MAX_MEDIA_BASE64 * 0.9);
});

test('votes count as in the app: a second tap keeps the vote, and a final vote stays', () => {
  const { addGroupMessage, updatePollVote, reset } = useChatStore.getState();
  const votes = () => useChatStore.getState().groupMessages[0]?.pollData?.votes;
  for (const allowVoteChange of [true, false]) {
    reset();
    addGroupMessage({ id: 'p', contentType: 'poll', pollData: { question: 'When?', options: ['a', 'b'], votes: {}, allowVoteChange } } as unknown as ChatMessage);
    updatePollVote('p', 'a', 'ann', true);
    updatePollVote('p', 'a', 'ann', true);
    assert.deepEqual(votes(), { a: ['ann'] });
    updatePollVote('p', 'b', 'ann', true);
    assert.deepEqual(votes(), allowVoteChange ? { a: [], b: ['ann'] } : { a: ['ann'] });
  }
  reset();
});

test('voice messages are recorded only in a form iPhones play', () => {
  const only = (...types: string[]) => (type: string) => types.includes(type);
  assert.equal(voiceMimeType(only('audio/mp4;codecs=mp4a.40.2', 'audio/mp4', 'audio/webm')), 'audio/mp4;codecs=mp4a.40.2');
  assert.equal(voiceMimeType(only('audio/mp4')), 'audio/mp4', 'Safari');
  assert.equal(voiceMimeType(only('audio/webm;codecs=opus', 'audio/webm', 'audio/ogg;codecs=opus')), null);
});
