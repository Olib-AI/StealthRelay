/*
 * Every state of the app with made-up data, for looking at it: `npm run dev`, then
 * /dev/states.html?state=lobby&theme=dark&data=many. Not part of the build, which starts at index.html.
 *
 * state: join | connecting | proof | waiting | refused | lobby
 * data:  usual | empty | many | bare
 * net:   reconnecting | offline-host | securing | unprotected | wrong-host | excluded
 */
import { createRoot } from 'react-dom/client';
import '../src/index.css';
import App from '../src/App.tsx';
import { useChatStore, type ChatMessage } from '../src/stores/chat.ts';
import { useConnectionStore } from '../src/stores/connection.ts';
import { usePoolStore } from '../src/stores/pool.ts';

const query = new URLSearchParams(location.search);
const state = query.get('state') ?? 'join';
const data = query.get('data') ?? 'usual';
const net = query.get('net');
document.documentElement.setAttribute('data-theme', query.get('theme') ?? 'dark');

const now = Date.now();
const POOL_ID = '3f1c2b9a-7d54-4e0f-9a61-0c8e5b7d2f13';
const LONG_NAME = 'Maximilian-Alexander von Hohenst';
type Someone = readonly [id: string, name: string, emoji: string, color: number];
const ME: Someone = ['me0c4f71', data === 'many' ? LONG_NAME : 'Jo', '🐙', 4];
const people: Someone[] = data === 'empty' ? [['host0000', 'Robin', '🦊', 1]] : [
  ['host0000', 'Robin', '🦊', 1], ['p2aa11bb', 'Sam', '🐼', 3], ['p3cc22dd', 'Alex', '🚀', 5], ['p4ee33ff', 'Kim', '🌵', 2],
];
if (data === 'many') {
  const emojis = ['🎸', '🐸', '🌙', '🍕', '🦁', '🐳', '🎯', '🐺'];
  for (let index = 0; index < 45; index += 1) {
    people.push([`x${index}aabbcc`, index % 9 === 0 ? `${LONG_NAME}` : `Member ${index + 1}`, emojis[index % 8]!, index % 8]);
  }
}

function photo(): string {
  const canvas = document.createElement('canvas');
  canvas.width = 960;
  canvas.height = 630;
  const context = canvas.getContext('2d')!;
  context.scale(1.5, 1.5);
  context.fillStyle = '#8fb8c9';
  context.fillRect(0, 0, 640, 420);
  context.fillStyle = '#f2d38b';
  context.beginPath();
  context.arc(500, 110, 46, 0, 7);
  context.fill();
  context.fillStyle = '#4d6f73';
  context.beginPath();
  for (const [x, y] of [[0, 330], [190, 130], [360, 320], [470, 210], [640, 350], [640, 420], [0, 420]] as const) context.lineTo(x, y);
  context.fill();
  return canvas.toDataURL('image/jpeg', 0.85).split(',')[1]!;
}

/** A few spoken words, as far as a picture of them goes. */
function voice(seconds: number): string {
  const rate = 8000;
  const samples = Array.from({ length: rate * seconds }, (_, index) => {
    const time = index / rate;
    const loudness = Math.abs(Math.sin(time * 5.1) * Math.sin(time * 1.7 + 0.6)) ** 0.8 * (0.35 + 0.65 * Math.abs(Math.sin(time * 0.9)));
    return Math.round(loudness * Math.sin(time * 2 * Math.PI * 180) * 12000) & 0xffff;
  });
  const text = (value: string) => [...value].map((letter) => letter.charCodeAt(0));
  const number = (value: number, bytes: number) => Array.from({ length: bytes }, (_, index) => (value >> (8 * index)) & 0xff);
  const size = samples.length * 2;
  const bytes = [
    ...text('RIFF'), ...number(36 + size, 4), ...text('WAVEfmt '), ...number(16, 4), ...number(1, 2), ...number(1, 2),
    ...number(rate, 4), ...number(rate * 2, 4), ...number(2, 2), ...number(16, 2), ...text('data'), ...number(size, 4),
    ...samples.flatMap((sample) => [sample & 0xff, sample >> 8]),
  ];
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

let count = 0;
function message(from: Someone, minutesAgo: number, part: Partial<ChatMessage>): ChatMessage {
  count += 1;
  return {
    id: `m${count}`, senderID: from[0], senderName: from[1], senderAvatarEmoji: from[2], senderAvatarColorIndex: from[3],
    contentType: 'text', timestamp: now - minutesAgo * 60_000, reactions: {}, mentions: [], isEncrypted: true, isPrivate: false, ...part,
  };
}

const connection = useConnectionStore.getState();
const pool = usePoolStore.getState();
const chat = useChatStore.getState();
pool.setUserProfile({ displayName: ME[1], avatarEmoji: ME[2], avatarColorIndex: ME[3] });

if (state === 'connecting' || state === 'proof' || state === 'waiting') {
  connection.setServerUrl('wss://relay.example.org');
  connection.setStatus(state === 'waiting' ? 'waiting_approval' : 'connecting');
  if (state === 'proof') connection.setPowProgress(1_284_000);
  if (state === 'waiting') connection.setKeyHint('A1B2C3D4');
}
if (state === 'refused') {
  connection.setError('The host did not let you in.');
  connection.setStatus('failed');
}

if (state === 'lobby') {
  connection.setServerUrl('wss://relay.example.org');
  connection.setJoinAccepted({ sessionToken: 't', peerId: ME[0], poolId: POOL_ID });
  connection.setSecurity(
    net === 'securing' ? { kind: 'securing' }
      : net === 'unprotected' ? { kind: 'hostNotProtected', legacyPeers: [] }
        : net === 'wrong-host' ? { kind: 'hostIdentityMismatch' }
          : { kind: 'protected', epoch: 1, excludedPeers: net === 'excluded' ? ['p3cc22dd'] : [] },
  );
  pool.setPoolInfo({ poolId: POOL_ID, name: `pool-${POOL_ID}`, hostPeerId: 'host0000', maxPeers: data === 'many' ? 64 : 16, currentPeers: people.length + 1 });
  pool.setPeers([ME, ...people].map(([peerId, displayName, avatarEmoji, avatarColorIndex]) => ({ peerId, displayName, publicKey: 'k', connectedAt: now, avatarEmoji, avatarColorIndex })));
  const [robin, sam, alex, kim] = people as [Someone, Someone, Someone, Someone];

  if (data === 'usual') {
    const first = message(robin, 34, { text: 'Morning! Who is bringing the tent on Saturday?' });
    const group = [
      message(sam, 60 * 27, { text: 'I found a nice place by the lake.' }),
      message(robin, 60 * 26, { contentType: 'system', senderID: 'system', text: 'Kim joined the pool' }),
      first,
      message(sam, 33, { text: 'I have one for four people. It needs a new peg or two, but it stays dry.' }),
      message(sam, 32, { text: 'And two mats @Jo' }),
      message(ME, 31, { text: 'Great, then I take the stove and the coffee.', isEncrypted: false, reactions: { '❤️': ['p2aa11bb', 'host0000'], '👍': ['p3cc22dd'] } }),
      message(alex, 22, { contentType: 'image', imageData: photo(), text: 'This is the view from the camp site' }),
      message(alex, 21, { contentType: 'voice', voiceData: voice(14), voiceDuration: 14 }),
      message(robin, 12, { contentType: 'poll', pollData: { question: 'When do we leave?', options: ['Friday evening', 'Saturday, 8:00', 'Saturday, 10:00'], votes: { 'Friday evening': ['p3cc22dd'], 'Saturday, 8:00': [ME[0], 'p2aa11bb', 'host0000'] }, allowVoteChange: true } }),
      message(kim, 4, { text: 'Saturday at 8 works for me too', reactions: { '🎉': [ME[0]] }, replyTo: { messageID: first.id, senderName: 'Robin', previewText: '' } }),
      message(ME, 2, { text: 'Perfect. I will send the train times tonight.', isEncrypted: false }),
    ];
    group.forEach((one) => useChatStore.getState().addGroupMessage(one));
    [
      message(sam, 18, { text: 'Can you pick me up at the station?' }),
      message(ME, 17, { text: 'Sure. Which train?' }),
      message(sam, 15, { text: 'The one at 7:12, platform 4. I have the tent and two bags, so I need the big trunk.' }),
      message(ME, 14, { text: 'No problem 👍' }),
      message(sam, 13, { contentType: 'emoji', emoji: '🎉' }),
    ].forEach((one) => useChatStore.getState().addPrivateMessage(sam[0], { ...one, isPrivate: true }));
    useChatStore.getState().addPrivateMessage('gone1234', message(['gone1234', 'Mika', '🐢', 0], 90, { text: 'I have to go, see you Saturday', isPrivate: true }));
  }
  if (data === 'many') {
    const words = 'The path along the lake is closed after the storm, so we take the ridge and meet at the hut. '.repeat(9);
    for (let index = 0; index < 500; index += 1) {
      const from = index % 5 === 0 ? ME : people[(index * 7) % people.length]!;
      const text = index % 23 === 0 ? words : index % 31 === 0 ? 'https://example.org/' + 'averylongaddresswithoutanybreak'.repeat(6) : index % 17 === 0 ? 'First line\nSecond line\n\nAnd one after an empty one' : `Message number ${index + 1}`;
      useChatStore.getState().addGroupMessage(message(from, (500 - index) * 3, { text, reactions: index % 29 === 0 ? { '👍': ['a', 'b', ME[0]], '❤️': ['c'], '😂': ['d'], '🔥': ['e', 'f'], '🎉': ['g'], '👏': ['h'] } : {} }));
    }
    const poll = message(people[5]!, 1, { contentType: 'poll', pollData: { question: words.slice(0, 180), options: ['Yes', words.slice(0, 120), 'No'], votes: { Yes: [ME[0], ...people.slice(0, 30).map(([id]) => id)] }, allowVoteChange: false } });
    useChatStore.getState().addGroupMessage(poll);
    useChatStore.getState().addGroupMessage(message(people[6]!, 0.6, { contentType: 'image' }));
    useChatStore.getState().addGroupMessage(message(people[6]!, 0.5, { contentType: 'voice' }));
    useChatStore.getState().addGroupMessage(message(people[7]!, 0.4, { text: 'Which one?', replyTo: { messageID: 'elsewhere', senderName: 'x', previewText: 'x' } }));
    for (const [index, person] of people.entries()) {
      if (index % 4 === 1) useChatStore.getState().addPrivateMessage(person[0], message(person, index, { text: words.slice(0, 90), isPrivate: true }));
    }
    useChatStore.setState({ unreadPrivate: { p2aa11bb: 3, x4aabbcc: 128 } });
  }

  if (data !== 'bare') {
    void crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']).then((key) => {
      for (const [id] of people) useChatStore.getState().setPeerSymmetricKey(id, key as CryptoKey);
    });
    for (const [id] of people) chat.setPeerSecurity(id, { safetyCode: '48213 90517 33820 11764', theirKey: 'A1B2 C3D4 90F1 77E0', yourKey: 'E5F6 0718 22CD 4B9A' });
  }
  if (net === 'reconnecting') setTimeout(() => connection.setStatus('reconnecting'), 50);
  if (net === 'offline-host') connection.setHostOffline(true);
}

/** A link this page takes for a good one. No relay knows it. */
function invite(expiry: number): string {
  const base64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
  const bytes = (length: number) => Array.from({ length }, () => 7);
  const token = { id: bytes(16), secret: bytes(32), pool: bytes(16), fp: bytes(8), exp: expiry, max: 0, addr: 'wss://relay.example.org', sig: '' };
  return `stealth://invite/${base64(new TextEncoder().encode(JSON.stringify(token)))}#v2.${base64(Uint8Array.from([2, ...bytes(64)]))}`;
}

// For driving it from a console or a script.
Object.assign(window, { states: { useChatStore, useConnectionStore, usePoolStore, message, people, ME, invite } });

createRoot(document.getElementById('root')!).render(<App />);
