import { memo, useMemo, useRef, useState } from 'react';
import { Check } from 'lucide-react';
import type { ChatMessage } from '../stores/chat.ts';
import type { Delivery } from '../view-model/delivery.ts';
import { messageTime } from '../view-model/transcript.ts';
import { IconButton } from '../ui/Button.tsx';
import { Popover } from '../ui/Popover.tsx';
import { cx } from '../ui/cx.ts';
import { ClockIcon, CopyIcon, MicOffIcon, PhotoOffIcon, ProblemIcon, ReplyIcon, SmileIcon, type Icon as IconType } from '../ui/icons.tsx';
import { useWindow } from '../desktop/window-context.ts';
import Avatar from './Avatar.tsx';
import ImageViewer from './ImageViewer.tsx';
import PollCard from './PollCard.tsx';
import { ReactionChoices } from './Reactions.tsx';
import { VoicePlayer } from './VoicePlayer.tsx';

const LONG_PRESS_MS = 420;
const COPIED_MS = 1500;

function detectImageMimeType(base64: string): string {
  if (base64.startsWith('/9j/')) return 'image/jpeg';
  if (base64.startsWith('iVBOR')) return 'image/png';
  if (base64.startsWith('R0lGOD')) return 'image/gif';
  if (base64.startsWith('UklGR')) return 'image/webp';
  return 'image/jpeg';
}

/** Mentions stand out by weight on your own bubble, by color on anyone else's. */
function MessageText({ text, isSelf }: { text: string; isSelf: boolean }) {
  return (
    <span className="whitespace-pre-wrap">
      {text.split(/(@\w+)/).map((part, index) =>
        index % 2 === 1 ? <strong key={index} className={cx('font-semibold', !isSelf && 'text-accent')}>{part}</strong> : part,
      )}
    </span>
  );
}

function Missing({ icon: Icon, children }: { icon: IconType; children: string }) {
  return (
    <p className="flex items-center gap-2 rounded-bubble border border-border bg-surface px-3 py-2.5 text-small text-secondary lg:rounded-md">
      <Icon aria-hidden className="size-4 shrink-0" />
      {children}
    </p>
  );
}

function Content({ message, isSelf, localPeerId, onVote }: { message: ChatMessage; isSelf: boolean; localPeerId: string | null; onVote: (option: string) => void }) {
  const [isViewing, setIsViewing] = useState(false);
  const imageUrl = useMemo(
    () => (message.contentType === 'image' && message.imageData ? `data:${detectImageMimeType(message.imageData)};base64,${message.imageData}` : null),
    [message.contentType, message.imageData],
  );
  const box = cx('max-w-full rounded-bubble lg:rounded-md', isSelf ? 'bg-accent' : 'border border-border bg-surface');
  const bubble = cx(box, isSelf ? 'text-on-accent' : 'text-primary');

  if (message.contentType === 'poll' && message.pollData) return <PollCard poll={message.pollData} localPeerId={localPeerId} onVote={onVote} />;
  if (message.contentType === 'emoji' && message.emoji && !message.text) return <span className="text-[44px] leading-[52px]">{message.emoji}</span>;
  if (message.contentType === 'voice') {
    if (!message.voiceData) return <Missing icon={MicOffIcon}>Voice message not available</Missing>;
    return (
      <div className={cx(box, 'flex w-[248px] items-center py-2 pr-3 pl-2.5', isSelf ? 'text-on-accent' : 'text-accent [--player-time:var(--text-primary)]')}>
        <VoicePlayer voiceData={message.voiceData} voiceDuration={message.voiceDuration} />
      </div>
    );
  }
  if (message.contentType === 'image') {
    if (!imageUrl) return <Missing icon={PhotoOffIcon}>Photo not available</Missing>;
    return (
      <div className={cx(bubble, 'w-fit overflow-hidden')}>
        <button type="button" aria-label="View Image" title="View Image" onClick={() => setIsViewing(true)} className="block">
          <img src={imageUrl} alt={message.text ?? 'Photo'} draggable={false} className="block max-h-[340px] min-h-12 max-w-full min-w-12 object-cover" />
        </button>
        {message.text && <p className="w-0 min-w-full px-3 py-2 text-body break-words"><MessageText text={message.text} isSelf={isSelf} /></p>}
        {isViewing && <ImageViewer src={imageUrl} caption={message.text} onClose={() => setIsViewing(false)} />}
      </div>
    );
  }
  return (
    <div className={cx(bubble, 'px-3 py-2 text-body break-words select-text [overflow-wrap:anywhere] pointer-coarse:select-none')}>
      {/* As wide as its longest line: see fitTextWidths. */}
      <div data-text>
        {message.emoji && <span className="mr-1 text-[24px]">{message.emoji}</span>}
        {message.text && <MessageText text={message.text} isSelf={isSelf} />}
      </div>
    </div>
  );
}

export interface MessageBubbleProps {
  message: ChatMessage;
  startsRun: boolean;
  endsRun: boolean;
  isSelf: boolean;
  /** Has the keyboard: its buttons can be reached with Tab. */
  isActive: boolean;
  /** In a private chat there is one other person, and the header says who. */
  showsSender: boolean;
  localPeerId: string | null;
  senderName: string;
  avatarEmoji: string;
  avatarColorIndex: number;
  /** What it answers, as this device has it. Null: it answers nothing. */
  quotedName: string | null;
  quotedText: string | null;
  delivery: Delivery;
  onReply: (message: ChatMessage) => void;
  onReact: (message: ChatMessage, emoji: string) => void;
  onVote: (message: ChatMessage, option: string) => void;
  /** A long press on a touch screen asks for what a pointer finds beside the message. */
  onActions: (message: ChatMessage) => void;
}

function MessageBubble({
  message, startsRun, endsRun, isSelf, isActive, showsSender, localPeerId, senderName, avatarEmoji, avatarColorIndex,
  quotedName, quotedText, delivery, onReply, onReact, onVote, onActions,
}: MessageBubbleProps) {
  const [isPicking, setIsPicking] = useState(false);
  const [didCopy, setDidCopy] = useState(false);
  const { isWide } = useWindow();
  const reactRef = useRef<HTMLButtonElement>(null);
  const pressTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const didLongPress = useRef(false);

  if (message.contentType === 'system') {
    return (
      <p className="mx-auto max-w-[520px] pt-1 pb-3 text-center text-caption text-tertiary select-text">{message.text}</p>
    );
  }

  const reactions = Object.entries(message.reactions);
  const copyText = message.contentType === 'text' ? message.text : undefined;

  const actionStop = isActive ? 0 : -1;

  function endPress() {
    if (pressTimer.current) clearTimeout(pressTimer.current);
    pressTimer.current = null;
  }

  function copy() {
    if (!copyText) return;
    void navigator.clipboard.writeText(copyText).then(() => {
      setDidCopy(true);
      setTimeout(() => setDidCopy(false), COPIED_MS);
    }).catch(() => {});
  }

  return (
    <div
      role="group"
      aria-label={`${isSelf ? 'You' : senderName}, ${messageTime(message.timestamp)}`}
      data-message={message.id}
      tabIndex={-1}
      className={cx('group flex gap-2 rounded-md', isSelf && 'flex-row-reverse', endsRun ? 'pb-3' : 'pb-[3px]')}
    >
      {!isSelf && showsSender && (startsRun ? <Avatar emoji={avatarEmoji} colorIndex={avatarColorIndex} size="sm" className={cx('self-start', isWide && 'mt-[18px]')} /> : <span className="w-[30px] shrink-0" />)}

      <div className={cx('flex min-w-0 flex-1 flex-col gap-[3px]', isSelf ? 'items-end' : 'items-start')}>
        {isWide && !isSelf && showsSender && startsRun && <span className="max-w-full truncate text-caption font-semibold text-secondary">{senderName}</span>}

        {message.replyTo && (
          <div className="max-w-[min(74%,560px)] border-l-2 border-accent pl-2 text-caption">
            {quotedText !== null ? (
              <>
                <p className="truncate font-semibold text-secondary">{quotedName}</p>
                <p className="truncate text-secondary">{quotedText}</p>
              </>
            ) : (
              <p className="text-secondary italic">Original not available</p>
            )}
          </div>
        )}

        <div className={cx('flex w-full items-center gap-1', isSelf && 'flex-row-reverse')}>
          <div
            className="max-w-[min(100%-52px,560px)] min-w-0 [-webkit-touch-callout:none] lg:max-w-[min(74%,560px)]"
            title={messageTime(message.timestamp)}
            onPointerDown={(event) => {
              didLongPress.current = false;
              if (event.pointerType !== 'touch') return;
              endPress();
              pressTimer.current = setTimeout(() => {
                didLongPress.current = true;
                onActions(message);
              }, LONG_PRESS_MS);
            }}
            onPointerUp={endPress}
            onPointerCancel={endPress}
            onPointerLeave={endPress}
            onContextMenu={(event) => {
              // Android sends this for a long press. A right click keeps the browser's own menu.
              if (pressTimer.current || didLongPress.current) event.preventDefault();
            }}
            onClickCapture={(event) => {
              if (!didLongPress.current) return;
              didLongPress.current = false;
              event.preventDefault();
              event.stopPropagation();
            }}
          >
            <Content message={message} isSelf={isSelf} localPeerId={localPeerId} onVote={(option) => onVote(message, option)} />
          </div>

          <div
            className={cx(
              'flex shrink-0 pointer-coarse:sr-only',
              isPicking || didCopy ? 'opacity-100' : 'opacity-0 group-hover:opacity-100 group-focus-visible:opacity-100 has-focus-visible:opacity-100',
              isSelf && 'flex-row-reverse',
            )}
          >
            <IconButton tabIndex={actionStop} icon={ReplyIcon} label="Reply" onClick={() => onReply(message)} />
            <IconButton tabIndex={actionStop} ref={reactRef} icon={SmileIcon} label="Add Reaction" isActive={isPicking} aria-expanded={isPicking} onClick={() => setIsPicking(!isPicking)} />
            {copyText && <IconButton tabIndex={actionStop} icon={didCopy ? Check : CopyIcon} label={didCopy ? 'Copied' : 'Copy Text'} onClick={copy} />}
          </div>
          {isPicking && (
            <Popover anchor={reactRef} label="Add Reaction" onClose={() => setIsPicking(false)}>
              <ReactionChoices onChoose={(emoji) => { onReact(message, emoji); setIsPicking(false); }} />
            </Popover>
          )}
        </div>

        {reactions.length > 0 && (
          <div className={cx('flex flex-wrap gap-1', isSelf && 'justify-end')}>
            {reactions.map(([emoji, reactors]) => {
              const isMine = localPeerId !== null && reactors.includes(localPeerId);
              return (
                <button
                  key={emoji}
                  type="button"
                  aria-pressed={isMine}
                  aria-label={`${emoji} ${reactors.length}`}
                  onClick={() => onReact(message, emoji)}
                  className={cx(
                    'relative inline-flex h-[26px] items-center gap-1 rounded-full border px-2 text-small tabular-nums pointer-coarse:h-8 pointer-coarse:px-2.5',
                    'pointer-coarse:after:absolute pointer-coarse:after:-inset-1.5',
                    isMine ? 'tint-accent border-accent text-accent' : 'border-border bg-surface text-secondary hover:border-border-strong',
                  )}
                >
                  <span className="text-[14px] leading-none">{emoji}</span>
                  {reactors.length}
                </button>
              );
            })}
          </div>
        )}

        {delivery === 'waiting' && (
          <p className="flex items-center gap-1 text-caption text-secondary"><ClockIcon aria-hidden className="size-3" />Waiting to send</p>
        )}
        {delivery === 'failed' && (
          <p className="flex items-center gap-1 text-caption text-danger"><ProblemIcon aria-hidden className="size-3" />Not sent</p>
        )}
        {/* No lock here: as in the app, the header says that the chat is encrypted. */}
        {delivery === null && endsRun && (
          <p className="flex max-w-full gap-1 px-0.5 text-caption text-tertiary tabular-nums">
            {!isWide && !isSelf && showsSender && <><span className="truncate font-medium text-secondary">{senderName}</span><span aria-hidden>·</span></>}
            <span className="shrink-0">{messageTime(message.timestamp)}</span>
          </p>
        )}
      </div>
    </div>
  );
}

export default memo(MessageBubble);
