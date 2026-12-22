import type { ChatMessage } from '../stores/chat.ts';
import { Dialog } from '../ui/Dialog.tsx';
import { PopoverItem } from '../ui/Popover.tsx';
import { CopyIcon, ReplyIcon } from '../ui/icons.tsx';

const REACTION_EMOJIS = ['👍', '❤️', '😂', '😮', '😢', '🔥', '🎉', '👏'];

export function ReactionChoices({ onChoose, isWide }: { onChoose: (emoji: string) => void; isWide?: boolean }) {
  return (
    <div className={isWide ? 'grid grid-cols-8' : 'flex p-1'}>
      {REACTION_EMOJIS.map((emoji) => (
        <button
          key={emoji}
          type="button"
          aria-label={emoji}
          onClick={() => onChoose(emoji)}
          className="flex h-11 min-w-9 items-center justify-center rounded-sm text-[24px] leading-none hover:bg-surface-secondary lg:h-9 lg:text-[20px]"
        >
          {emoji}
        </button>
      ))}
    </div>
  );
}

interface MessageActionsProps {
  title: string;
  message: ChatMessage;
  onReact: (emoji: string) => void;
  onReply: () => void;
  onClose: () => void;
}

/** What a long press on a message opens. */
export function MessageActions({ title, message, onReact, onReply, onClose }: MessageActionsProps) {
  const text = message.contentType === 'text' ? message.text : undefined;
  return (
    <Dialog title={title} size="small" onClose={onClose} closesOnOutsideClick>
      <div className="-m-2 space-y-2">
        <ReactionChoices isWide onChoose={(emoji) => { onReact(emoji); onClose(); }} />
        <div className="border-t border-separator pt-2">
          <PopoverItem icon={<ReplyIcon aria-hidden className="size-5" />} onClick={() => { onClose(); onReply(); }}>Reply</PopoverItem>
          {text && (
            <PopoverItem icon={<CopyIcon aria-hidden className="size-5" />} onClick={() => { void navigator.clipboard.writeText(text).catch(() => {}); onClose(); }}>Copy Text</PopoverItem>
          )}
        </div>
      </div>
    </Dialog>
  );
}
