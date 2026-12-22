import { useCallback, useEffect, useMemo, useState } from 'react';
import { ChevronLeft } from 'lucide-react';
import { v4 as uuidv4 } from 'uuid';
import { openConversation, useChatStore } from '../stores/chat.ts';
import type { ChatMessage } from '../stores/chat.ts';
import { useConnectionStore } from '../stores/connection.ts';
import { usePoolStore } from '../stores/pool.ts';
import { transport } from '../transport/websocket.ts';
import { appleTimestamp } from '../utils/time.ts';
import type { EncryptedChatMessage } from '../protocol/messages.ts';
import { usePeople, usePoolSummary } from '../hooks/usePool.ts';
import { useWindow } from '../desktop/window-context.ts';
import { useDeliveryStore, type Recipient } from '../view-model/delivery.ts';
import { protectionOf } from '../view-model/pool.ts';
import { messageTime } from '../view-model/transcript.ts';
import Avatar from '../components/Avatar.tsx';
import ChatInput from '../components/ChatInput.tsx';
import { ConversationSidebar, PrivateChats } from '../components/Conversations.tsx';
import { SecurityCodeButton, SecurityCodeDialog } from '../components/PeerSecurityCode.tsx';
import { MessageActions } from '../components/Reactions.tsx';
import Transcript from '../components/Transcript.tsx';
import { StatusDot } from '../ui/Badge.tsx';
import { Button } from '../ui/Button.tsx';
import { cx } from '../ui/cx.ts';
import { Notice } from '../ui/Notice.tsx';
import { Segments } from '../ui/Segments.tsx';
import { SplitView } from '../ui/SplitView.tsx';
import { Fact, StateView } from '../ui/StateView.tsx';
import { ChatsIcon, InfoIcon, LockIcon, PeopleIcon, PersonIcon, PoolIcon, ShieldAlertIcon, ShieldIcon } from '../ui/icons.tsx';

const NO_MESSAGES: ChatMessage[] = [];

type Content = Pick<EncryptedChatMessage, 'contentType' | 'text' | 'voiceData' | 'voiceDuration' | 'imageData' | 'pollData' | 'replyTo'>;

/** A private chat or the group's: what was said, and the field for what comes next. */
function Conversation({ peerId }: { peerId: string | null }) {
  const isGroup = peerId === null;
  const messages = useChatStore((s) => (peerId === null ? s.groupMessages : s.privateMessages[peerId])) ?? NO_MESSAGES;
  const markGroupRead = useChatStore((s) => s.markGroupRead);
  const markPrivateRead = useChatStore((s) => s.markPrivateRead);
  const setDraft = useChatStore((s) => s.setDraft);
  const hasKey = useChatStore((s) => peerId !== null && s.peerSymmetricKeys[peerId] !== undefined);
  const lastKeyAt = useDeliveryStore((s) => (peerId === null ? 0 : (s.lastKeyAt[peerId] ?? 0)));
  const conversation = useChatStore(openConversation);
  const localPeerId = useConnectionStore((s) => s.localPeerId);
  const peers = usePoolStore((s) => s.peers);
  const userProfile = usePoolStore((s) => s.userProfile);
  const isReconnecting = useConnectionStore((s) => s.status === 'reconnecting');
  const people = usePeople();
  const [actionsFor, setActionsFor] = useState<ChatMessage | null>(null);
  const person = people.find((candidate) => candidate.peerId === peerId);
  const isHere = person?.isHere ?? false;
  const recipient = useMemo((): Recipient | null => (isGroup ? null : { isHere, hasKey, lastKeyAt }), [isGroup, isHere, hasKey, lastKeyAt]);
  const newestId = messages.at(-1)?.id;

  // The newest message's ID, not a count: a long chat stops growing at its cap.
  useEffect(() => {
    if (peerId === null) markGroupRead();
    else markPrivateRead(peerId);
  }, [peerId, newestId, markGroupRead, markPrivateRead]);

  const send = useCallback((content: Content) => {
    if (!localPeerId) return;
    const message = {
      ...content,
      id: uuidv4(),
      senderID: localPeerId,
      senderName: userProfile.displayName,
      reactions: {},
      mentions: [],
      senderAvatarEmoji: userProfile.avatarEmoji,
      senderAvatarColorIndex: userProfile.avatarColorIndex,
    };
    // The transport encrypts it for each peer, in either kind of chat.
    transport.sendChatMessage({ ...message, timestamp: appleTimestamp() }, peerId === null ? null : [peerId]);
    const store = useChatStore.getState();
    const local: ChatMessage = {
      ...message,
      timestamp: Date.now(),
      isEncrypted: peerId !== null && store.peerSymmetricKeys[peerId] !== undefined,
      isPrivate: peerId !== null,
    };
    if (peerId === null) store.addGroupMessage(local);
    else store.addPrivateMessage(peerId, local);
  }, [localPeerId, userProfile, peerId]);

  const handleReply = useCallback((message: ChatMessage) => setDraft(conversation, { replyingTo: message }), [conversation, setDraft]);

  const handleReact = useCallback((message: ChatMessage, emoji: string) => {
    if (!localPeerId) return;
    const isAdding = !(message.reactions[emoji] ?? []).includes(localPeerId);
    useChatStore.getState().addReaction(message.id, emoji, localPeerId, peerId === null, peerId ?? undefined);
    transport.sendReaction(message.id, emoji, localPeerId, isAdding, peerId === null ? null : [peerId]);
  }, [localPeerId, peerId]);

  const handleVote = useCallback((message: ChatMessage, option: string) => {
    if (!localPeerId) return;
    useChatStore.getState().updatePollVote(message.id, option, localPeerId, peerId === null, peerId ?? undefined);
    transport.sendPollVote(message.id, option, localPeerId, peerId === null ? null : [peerId]);
  }, [localPeerId, peerId]);

  return (
    <>
      <Transcript
        key={conversation}
        messages={messages}
        peers={peers}
        localPeerId={localPeerId}
        recipient={recipient}
        onReply={handleReply}
        onReact={handleReact}
        onVote={handleVote}
        onActions={setActionsFor}
      />

      {!isGroup && !isHere ? (
        <div className="shrink-0 border-t border-separator">
          <Notice isBar tone="neutral" icon={InfoIcon} role="status">This person left the pool. Private messages can't wait for them: you can write again when they are back.</Notice>
        </div>
      ) : (
        <>
          {!isGroup && !hasKey && !isReconnecting && (
            <Notice isBar tone="warning" icon={LockIcon} role="status">Setting up encryption. Your messages go out as soon as it is ready.</Notice>
          )}
          <ChatInput
            key={conversation}
            conversation={conversation}
            people={isGroup ? people : []}
            onSendMessage={(text, replyTo) => send({ contentType: 'text', text, replyTo })}
            onSendPoll={(question, options, allowVoteChange) => send({ contentType: 'poll', pollData: { question, options, votes: {}, allowVoteChange } })}
            onSendVoice={(voiceData, voiceDuration) => send({ contentType: 'voice', voiceData, voiceDuration })}
            onSendImage={(imageData, text) => send({ contentType: 'image', imageData, text })}
          />
        </>
      )}

      {actionsFor && (
        <MessageActions
          title={`${actionsFor.senderID === localPeerId ? 'You' : actionsFor.senderName}, ${messageTime(actionsFor.timestamp)}`}
          message={actionsFor}
          onReact={(emoji) => handleReact(actionsFor, emoji)}
          onReply={() => handleReply(actionsFor)}
          onClose={() => setActionsFor(null)}
        />
      )}
    </>
  );
}

/** Up to three of the people here, one over the other. */
function Faces() {
  const { avatarEmoji, avatarColorIndex } = usePoolStore((s) => s.userProfile);
  // Oneself first, as in the app, so that these are as many as the number beside them.
  const here = [{ peerId: '', avatarEmoji, avatarColorIndex }, ...usePeople().filter((person) => person.isHere)];
  return (
    <span aria-hidden className="flex">
      {here.slice(0, 3).map((person) => (
        <span key={person.peerId} className="-ml-1.5 rounded-full border-[1.5px] border-surface">
          <Avatar emoji={person.avatarEmoji} colorIndex={person.avatarColorIndex} size="xs" />
        </span>
      ))}
      {here.length > 3 && (
        <span className="-ml-1.5 flex h-[25px] min-w-[25px] items-center justify-center rounded-full border-[1.5px] border-surface bg-surface-elevated px-1 text-[10px] font-semibold text-secondary">
          +{here.length - 3}
        </span>
      )}
    </span>
  );
}

const PROTECTION_TEXT = { success: 'text-success', warning: 'text-warning', danger: 'text-danger' } as const;

interface ChatViewProps {
  onOpenGroup: () => void;
  onOpenPerson: (peerId: string) => void;
  onOpenPrivateChats: () => void;
}

/** Pool Chat while in a pool: with a sidebar on a large screen, with Group and Private on a small one. */
export function ChatView({ onOpenGroup, onOpenPerson, onOpenPrivateChats }: ChatViewProps) {
  const kind = useChatStore((s) => s.currentView);
  const selectedPeerId = useChatStore((s) => s.selectedPrivatePeerId);
  const unreadGroup = useChatStore((s) => s.unreadGroup);
  const unreadPrivate = useChatStore((s) => Object.values(s.unreadPrivate).reduce((sum, count) => sum + count, 0));
  const hasCode = useChatStore((s) => selectedPeerId !== null && s.peerSecurity[selectedPeerId] !== undefined);
  const security = useConnectionStore((s) => s.security);
  const pool = usePoolSummary();
  const people = usePeople();
  const { isWide } = useWindow();
  const [showsCode, setShowsCode] = useState(false);
  const peerId = kind === 'private' ? selectedPeerId : null;
  const person = people.find((candidate) => candidate.peerId === peerId);
  const name = person?.name ?? 'Private Chat';
  const protection = protectionOf(security);

  // A large screen has no list to go back to: private, with nobody chosen, is the group's chat.
  const isNowhere = isWide && kind === 'private' && selectedPeerId === null;
  useEffect(() => {
    if (isNowhere) onOpenGroup();
  }, [isNowhere, onOpenGroup]);

  const presence = peerId === null || pool.isReconnecting ? pool.presence : person?.isHere ? 'Online' : 'Offline';
  const presenceTone = pool.isReconnecting ? 'warning' : peerId === null || person?.isHere ? 'success' : 'neutral';
  const code = hasCode && <SecurityCodeButton name={name} onClick={() => setShowsCode(true)} />;
  const codeDialog = showsCode && peerId !== null && <SecurityCodeDialog peerId={peerId} name={name} onClose={() => setShowsCode(false)} />;

  const protectionLabel = (
    <span className={cx('flex shrink-0 items-center gap-1 px-1.5 text-caption font-medium whitespace-nowrap', PROTECTION_TEXT[protection.tone])}>
      {protection.tone === 'success' ? <LockIcon aria-hidden className="size-3" /> : <ShieldAlertIcon aria-hidden className="size-3" />}
      {protection.label}
    </span>
  );

  if (isWide) {
    return (
      <SplitView
        label="Conversations"
        sidebar={(onChosen) => (
          <ConversationSidebar openPeerId={peerId} onOpenGroup={() => { onChosen(); onOpenGroup(); }} onOpenPerson={(id) => { onChosen(); onOpenPerson(id); }} />
        )}
        leading={<span className="flex min-w-0 items-center gap-1.5 text-small text-secondary"><StatusDot tone={presenceTone} /><span className="truncate">{presence}</span></span>}
        title={peerId === null ? (pool.name ?? 'Group Chat') : name}
        trailing={peerId === null ? protectionLabel : code}
      >
        <Conversation key={peerId ?? 'group'} peerId={peerId} />
        {codeDialog}
      </SplitView>
    );
  }

  if (peerId !== null) {
    return (
      <>
        <div className="flex h-header shrink-0 items-center gap-2 border-b border-separator bg-surface pr-1">
          <button type="button" aria-label="Back to private chats" onClick={onOpenPrivateChats} className="-mr-1 flex h-full w-11 shrink-0 items-center justify-center text-accent">
            <ChevronLeft aria-hidden className="size-6" />
          </button>
          {person && <Avatar emoji={person.avatarEmoji} colorIndex={person.avatarColorIndex} size="sm" />}
          <div className="min-w-0 flex-1">
            <h3 className="truncate text-body leading-[19px] font-semibold">{name}</h3>
            <p className="truncate text-caption text-secondary">{presence}</p>
          </div>
          {code}
        </div>
        <Conversation key={peerId} peerId={peerId} />
        {codeDialog}
      </>
    );
  }
  return (
    <>
      <div className="shrink-0 border-b border-separator bg-surface px-2 pb-1.5 short:flex short:flex-row-reverse short:pb-0">
        <div className="flex min-h-9 items-center gap-2 px-1.5 text-small whitespace-nowrap text-secondary">
          <StatusDot tone={pool.tone} />
          <span className="truncate">{pool.label}</span>
          {protectionLabel}
          <span className="flex-1" />
          <Faces />
          {!pool.isReconnecting && pool.presence}
        </div>
        <Segments
          label="Conversations"
          options={[
            { value: 'group', label: 'Group', icon: PeopleIcon, unread: kind === 'group' ? 0 : unreadGroup },
            { value: 'private', label: 'Private', icon: PersonIcon, unread: unreadPrivate },
          ]}
          value={kind}
          onChange={(next) => (next === 'group' ? onOpenGroup() : onOpenPrivateChats())}
        />
      </div>
      {kind === 'group' ? <Conversation peerId={null} /> : <PrivateChats onOpenPerson={onOpenPerson} />}
    </>
  );
}

/** Pool Chat without a pool. */
export function NoChatView({ onOpenPool }: { onOpenPool: () => void }) {
  const pool = usePoolSummary();
  const { isWide } = useWindow();
  const state = <span className="flex min-w-0 items-center gap-1.5 text-small text-secondary"><StatusDot tone={isWide ? 'neutral' : 'warning'} /><span className="truncate">Not connected to pool</span></span>;
  const content = (
    <div className="flex min-h-0 flex-1 flex-col items-center overflow-y-auto p-6">
      <div className="my-auto">
        <StateView icon={ChatsIcon} title={pool.label === 'Not Connected' ? pool.label : 'Not Connected Yet'} text="Join a Connection Pool to start chatting">
          <Button icon={PoolIcon} onClick={onOpenPool}>Open Connection Pool</Button>
        </StateView>
      </div>
      <Fact icon={ShieldIcon}>End-to-end encrypted</Fact>
    </div>
  );
  if (!isWide) {
    return (
      <>
        <div className="flex h-10 shrink-0 items-center border-b border-separator bg-surface px-(--pane-margin)">{state}</div>
        {content}
      </>
    );
  }
  return (
    <SplitView label="Conversations" leading={state} sidebar={() => <p className="p-4 text-center text-small text-tertiary">Conversations you have in a pool stay here.</p>}>
      {content}
    </SplitView>
  );
}
