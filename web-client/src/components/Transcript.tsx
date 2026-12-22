import { Fragment, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react';
import { ArrowDown } from 'lucide-react';
import { useWindow } from '../desktop/window-context.ts';
import type { ChatMessage } from '../stores/chat.ts';
import { shownName } from '../protocol/peer-names.ts';
import { resolveReply } from '../protocol/reply.ts';
import type { Peer } from '../stores/pool.ts';
import { deliveryOf, useDeliveryStore, type Recipient } from '../view-model/delivery.ts';
import { dayTitle, PAGE_SIZE, transcriptRows } from '../view-model/transcript.ts';
import { Button } from '../ui/Button.tsx';
import { ChatsIcon } from '../ui/icons.tsx';
import ErrorBoundary from './ErrorBoundary.tsx';
import MessageBubble from './MessageBubble.tsx';

/** This close to the end counts as reading along. */
const FOLLOW_DISTANCE = 80;

/**
 * CSS makes a bubble whose text wraps as wide as it may get. In the app it is as wide as its longest line.
 * Measured together, then set together, so the page is laid out once.
 */
function fitTextWidths(content: HTMLElement, width: number) {
  const texts = [...content.querySelectorAll<HTMLElement>('[data-text]')].filter((text) => text.dataset.text !== String(width));
  for (const text of texts) text.style.width = '';
  const range = document.createRange();
  // A window that is just opening is drawn a little smaller than it is.
  const scale = content.getBoundingClientRect().width / content.offsetWidth || 1;
  const widths = texts.map((text) => {
    range.selectNodeContents(text);
    return Math.ceil(range.getBoundingClientRect().width / scale);
  });
  texts.forEach((text, index) => {
    text.dataset.text = String(width);
    text.style.width = `${widths[index]}px`;
  });
}

function sizeOf(scroller: HTMLElement | null): string {
  return `${scroller?.clientHeight}/${scroller?.scrollHeight}`;
}

interface TranscriptProps {
  messages: ChatMessage[];
  peers: Peer[];
  localPeerId: string | null;
  recipient: Recipient | null;
  onReply: (message: ChatMessage) => void;
  onReact: (message: ChatMessage, emoji: string) => void;
  onVote: (message: ChatMessage, option: string) => void;
  onActions: (message: ChatMessage) => void;
}

function Transcript({ messages, peers, localPeerId, recipient, onReply, onReact, onVote, onActions }: TranscriptProps) {
  const [limit, setLimit] = useState(PAGE_SIZE);
  const [isBehind, setIsBehind] = useState(false);
  const holds = useDeliveryStore((s) => s.holds);
  const scrollerRef = useRef<HTMLDivElement>(null);
  const contentRef = useRef<HTMLDivElement>(null);
  const isFollowing = useRef(true);
  /** Its size at the last look: a scroll that comes with another one is the page's doing, not the reader's. */
  const lastSize = useRef('');
  /** Where the reader stood, from the end, before earlier messages came in above. */
  const keepFromEnd = useRef<number | null>(null);

  const rows = useMemo(() => transcriptRows(messages.slice(-limit)), [messages, limit]);
  const byId = useMemo(() => new Map(peers.map((peer) => [peer.peerId, peer])), [peers]);

  /** The message that has the keyboard. Only its buttons are on the way of the Tab key, not those of hundreds. */
  const [activeId, setActiveId] = useState<string | null>(null);

  function handleKeyDown(event: KeyboardEvent<HTMLElement>) {
    if ((event.key !== 'ArrowUp' && event.key !== 'ArrowDown') || !(event.target instanceof HTMLElement)) return;
    const all = [...event.currentTarget.querySelectorAll<HTMLElement>('[data-message]')];
    const at = all.findIndex((row) => row.contains(event.target as HTMLElement));
    const next = at === -1 ? all.at(-1) : all[at + (event.key === 'ArrowUp' ? -1 : 1)];
    event.preventDefault();
    next?.focus();
  }

  const toEnd = useCallback((behavior: ScrollBehavior = 'instant') => {
    const scroller = scrollerRef.current;
    scroller?.scrollTo({ top: scroller.scrollHeight, behavior });
  }, []);

  const { width } = useWindow();
  useLayoutEffect(() => {
    if (contentRef.current) fitTextWidths(contentRef.current, width);
  }, [rows, width]);

  // Pictures load, bubbles wrap anew and the keyboard comes up: whoever reads along stays at the end.
  useEffect(() => {
    const observer = new ResizeObserver(() => {
      lastSize.current = sizeOf(scrollerRef.current);
      if (isFollowing.current) toEnd();
    });
    if (scrollerRef.current) observer.observe(scrollerRef.current);
    if (contentRef.current) observer.observe(contentRef.current);
    return () => observer.disconnect();
  }, [toEnd]);

  // One's own message is always shown.
  const newest = messages.at(-1);
  const ownNewestId = newest && newest.senderID === localPeerId ? newest.id : null;
  useLayoutEffect(() => {
    isFollowing.current = isFollowing.current || ownNewestId !== null;
    if (isFollowing.current) toEnd();
  }, [ownNewestId, toEnd]);

  useLayoutEffect(() => {
    const scroller = scrollerRef.current;
    if (!scroller || keepFromEnd.current === null) return;
    scroller.scrollTop = scroller.scrollHeight - keepFromEnd.current;
    keepFromEnd.current = null;
  }, [limit]);

  function handleScroll() {
    const scroller = scrollerRef.current;
    if (!scroller) return;
    if (isFollowing.current && lastSize.current !== sizeOf(scroller)) {
      lastSize.current = sizeOf(scroller);
      toEnd();
      return;
    }
    isFollowing.current = scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight < FOLLOW_DISTANCE;
    setIsBehind(!isFollowing.current);
  }

  function showEarlier() {
    const scroller = scrollerRef.current;
    if (scroller) keepFromEnd.current = scroller.scrollHeight - scroller.scrollTop;
    setLimit(limit + PAGE_SIZE);
  }

  return (
    <div className="relative min-h-0 flex-1">
      <div
        ref={scrollerRef}
        role="log"
        aria-label="Messages"
        tabIndex={0}
        onScroll={handleScroll}
        onKeyDown={handleKeyDown}
        onFocus={(event) => setActiveId(event.target.closest<HTMLElement>('[data-message]')?.dataset.message ?? null)}
        className="h-full overflow-x-hidden overflow-y-auto overscroll-contain -outline-offset-2"
      >
        <div ref={contentRef} className="mx-auto flex min-h-full w-full max-w-(--reading-width) flex-col justify-end px-(--pane-margin) pt-4">
          {messages.length === 0 && (
            <div className="m-auto flex flex-col items-center gap-1 pb-4 text-center">
              <ChatsIcon aria-hidden className="mb-1 size-9 text-tertiary" />
              <p className="text-body font-semibold">No messages yet</p>
              <p className="text-small text-secondary">Be the first to say hello!</p>
            </div>
          )}
          {messages.length > limit && (
            <div className="flex justify-center pb-4">
              <Button kind="secondary" size="compact" onClick={showEarlier}>Show Earlier Messages</Button>
            </div>
          )}
          {rows.map(({ message, day, startsRun, endsRun }) => {
            const isSelf = message.senderID === localPeerId;
            const sender = byId.get(message.senderID);
            const quoted = message.replyTo ? resolveReply(message.replyTo, messages) : null;
            return (
              <Fragment key={message.id}>
                {day !== null && (
                  <p className="pt-1 pb-3 text-center text-caption text-tertiary">{dayTitle(day)}</p>
                )}
                <ErrorBoundary fallback={<p className="pb-4 text-center text-caption text-secondary">This message couldn't be shown.</p>}>
                  <MessageBubble
                    message={message}
                    startsRun={startsRun}
                    endsRun={endsRun}
                    isSelf={isSelf}
                    isActive={message.id === activeId}
                    showsSender={recipient === null}
                    localPeerId={localPeerId}
                    senderName={sender ? shownName(sender) : message.senderName}
                    avatarEmoji={message.senderAvatarEmoji ?? sender?.avatarEmoji ?? '😀'}
                    avatarColorIndex={message.senderAvatarColorIndex ?? sender?.avatarColorIndex ?? 0}
                    quotedName={quoted?.senderName ?? null}
                    quotedText={quoted?.text ?? null}
                    delivery={isSelf ? deliveryOf(message, holds, recipient) : null}
                    onReply={onReply}
                    onReact={onReact}
                    onVote={onVote}
                    onActions={onActions}
                  />
                </ErrorBoundary>
              </Fragment>
            );
          })}
        </div>
      </div>
      {isBehind && (
        <button
          type="button"
          aria-label="Jump to latest"
          title="Jump to latest"
          onClick={() => {
            isFollowing.current = true;
            toEnd(window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'instant' : 'smooth');
          }}
          className="animate-appear absolute right-3 bottom-3 flex size-[max(var(--target),34px)] items-center justify-center rounded-full border border-border bg-surface-elevated text-accent shadow-floating hover:border-border-strong"
        >
          <ArrowDown aria-hidden className="size-4" />
        </button>
      )}
    </div>
  );
}

export default Transcript;
