import { useState, useEffect } from 'react';
import { useChatStore } from '../stores/chat.ts';
import type { ChatMessage } from '../stores/chat.ts';
import { usePoolStore } from '../stores/pool.ts';
import { useConnectionStore } from '../stores/connection.ts';
import { previewText } from '../view-model/transcript.ts';
import Avatar from './Avatar.tsx';
import { sendNotification } from '../hooks/useNotifications.ts';
import { shownName } from '../protocol/peer-names.ts';

interface Toast {
  id: string;
  message: ChatMessage;
  isPrivate: boolean;
  peerId?: string;
}

interface ChatNotificationProps {
  currentView: string;
  onNavigateToChat?: (view: 'group' | 'private', peerId?: string) => void;
}

function ChatNotification({ currentView, onNavigateToChat }: ChatNotificationProps) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const peers = usePoolStore((s) => s.peers);
  const chatTab = useChatStore((s) => s.currentView);
  const openPeerId = useChatStore((s) => s.selectedPrivatePeerId);

  // Subscribe to store changes outside React render cycle
  useEffect(() => {
    // The newest message's ID, not a count: a long chat stops growing at its cap.
    let prevGroupNewest = useChatStore.getState().groupMessages.at(-1)?.id;
    const prevPrivateNewest: Record<string, string | undefined> = {};
    for (const [pid, msgs] of Object.entries(useChatStore.getState().privateMessages)) {
      prevPrivateNewest[pid] = msgs.at(-1)?.id;
    }

    const unsub = useChatStore.subscribe((state) => {
      const localPeerId = useConnectionStore.getState().localPeerId;
      const chatTab = state.currentView;
      const selectedPeer = state.selectedPrivatePeerId;
      const isOnChat = currentView === 'chat';
      const isViewingGroup = isOnChat && chatTab === 'group';
      const isViewingPrivate = isOnChat && chatTab === 'private';

      // Check group messages
      const newestGroup = state.groupMessages.at(-1);
      if (newestGroup && newestGroup.id !== prevGroupNewest) {
        const newMsg = newestGroup;
        if (newMsg && newMsg.senderID !== 'system' && !newMsg.isHistory && newMsg.senderID !== localPeerId && !isViewingGroup) {
          const id = newMsg.id + '-toast';
          setToasts((prev) => {
            if (prev.some((t) => t.id === id)) return prev;
            return [...prev, { id, message: newMsg, isPrivate: false }].slice(-3);
          });
          setTimeout(() => setToasts((prev) => prev.filter((t) => t.id !== id)), 4000);
          sendNotification('group-' + newMsg.id);
        }
      }
      prevGroupNewest = newestGroup?.id;

      // Check private messages
      for (const [peerId, msgs] of Object.entries(state.privateMessages)) {
        const newest = msgs.at(-1);
        if (newest && newest.id !== prevPrivateNewest[peerId]) {
          const newMsg = newest;
          const isViewingThisChat = isViewingPrivate && selectedPeer === peerId;
          if (newMsg && newMsg.senderID !== localPeerId && !isViewingThisChat) {
            const id = newMsg.id + '-toast';
            setToasts((prev) => {
              if (prev.some((t) => t.id === id)) return prev;
              return [...prev, { id, message: newMsg, isPrivate: true, peerId }].slice(-3);
            });
            setTimeout(() => setToasts((prev) => prev.filter((t) => t.id !== id)), 4000);
            sendNotification('private-' + newMsg.id);
          }
        }
        prevPrivateNewest[peerId] = newest?.id;
      }
    });

    return unsub;
  }, [currentView]);

  function handleToastClick(toast: Toast) {
    setToasts((prev) => prev.filter((t) => t.id !== toast.id));
    onNavigateToChat?.(toast.isPrivate ? 'private' : 'group', toast.peerId);
  }

  // Gone as soon as the chat it speaks of is open.
  const isOpen = (toast: Toast) => currentView === 'chat' && (toast.isPrivate ? chatTab === 'private' && openPeerId === toast.peerId : chatTab === 'group');
  const shown = toasts.filter((toast) => !isOpen(toast));
  if (shown.length === 0) return null;

  return (
    <div role="status" className="pointer-events-none absolute top-14 right-3 left-3 z-50 flex flex-col gap-2 md:left-auto md:w-[340px] lg:top-26 lg:right-6">
      {shown.map((toast) => {
        const { message } = toast;
        const peer = peers.find((p) => p.peerId === message.senderID);
        return (
          <button
            key={toast.id}
            type="button"
            onClick={() => handleToastClick(toast)}
            className="animate-appear pointer-events-auto flex w-full items-center gap-3 rounded-md border border-border bg-surface-elevated px-3 py-2.5 text-left shadow-floating hover:border-border-strong"
          >
            <Avatar
              emoji={message.senderAvatarEmoji ?? peer?.avatarEmoji ?? '😀'}
              colorIndex={message.senderAvatarColorIndex ?? peer?.avatarColorIndex ?? 0}
              size="sm"
            />
            <span className="min-w-0 flex-1">
              <span className="flex items-baseline gap-2">
                <span className="truncate text-small font-semibold">{peer ? shownName(peer) : message.senderName}</span>
                <span className="ml-auto shrink-0 text-caption text-secondary">{toast.isPrivate ? 'Private' : 'Group Chat'}</span>
              </span>
              <span className="block truncate text-small text-secondary">{previewText(message)}</span>
            </span>
          </button>
        );
      })}
    </div>
  );
}

export default ChatNotification;
