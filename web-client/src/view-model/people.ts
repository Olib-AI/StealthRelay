import { foldName, mixesScripts, shownName } from '../protocol/peer-names.ts';
import type { ChatMessage } from '../stores/chat.ts';
import type { Peer } from '../stores/pool.ts';
import { previewText } from './transcript.ts';

export interface Person {
  peerId: string;
  name: string;
  avatarEmoji: string;
  avatarColorIndex: number;
  isHere: boolean;
  isHost: boolean;
  unread: number;
  lastMessage: string | null;
}

interface PeopleInput {
  peers: readonly Peer[];
  localPeerId: string | null;
  localName: string;
  hostPeerId: string | null;
  privateMessages: Readonly<Record<string, ChatMessage[]>>;
  unreadPrivate: Readonly<Record<string, number>>;
}

/**
 * Everyone here, then anyone who left but wrote privately: that chat stays readable, as in the app.
 * Someone who left has no `nameTag` any more, so a name that reads like another one gets its key again.
 */
export function listPeople({ peers, localPeerId, localName, hostPeerId, privateMessages, unreadPrivate }: PeopleInput): Person[] {
  const summary = (peerId: string) => {
    const last = privateMessages[peerId]?.at(-1);
    return {
      peerId,
      isHost: peerId === hostPeerId,
      unread: unreadPrivate[peerId] ?? 0,
      lastMessage: last ? `${last.senderID === localPeerId ? 'You: ' : ''}${previewText(last)}` : null,
    };
  };
  const here = peers.filter((peer) => peer.peerId !== localPeerId).map((peer): Person => ({
    ...summary(peer.peerId),
    name: shownName(peer),
    avatarEmoji: peer.avatarEmoji,
    avatarColorIndex: peer.avatarColorIndex,
    isHere: true,
  }));

  const present = new Set(peers.map((peer) => peer.peerId));
  const gone = Object.entries(privateMessages)
    .filter(([peerId, messages]) => !present.has(peerId) && messages.length > 0)
    .map(([peerId, messages]) => ({ peerId, theirs: messages.findLast((message) => message.senderID === peerId) }));
  const names = [localName, ...peers.map((peer) => peer.displayName), ...gone.map(({ theirs }) => theirs?.senderName ?? '')].map(foldName);
  const away = gone.map(({ peerId, theirs }): Person => {
    const claimed = theirs?.senderName ?? 'Someone';
    const isShared = names.filter((name) => name === foldName(claimed)).length > 1 || mixesScripts(claimed);
    return {
      ...summary(peerId),
      name: shownName({ displayName: claimed, nameTag: isShared ? peerId.slice(0, 8) : null }),
      avatarEmoji: theirs?.senderAvatarEmoji ?? '😀',
      avatarColorIndex: theirs?.senderAvatarColorIndex ?? 0,
      isHere: false,
    };
  });
  return [...here, ...away];
}
