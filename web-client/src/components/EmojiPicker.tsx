import type { RefObject } from 'react';
import { Popover } from '../ui/Popover.tsx';

const EMOJI_CATEGORIES = {
  'Smileys': ['😀', '😃', '😄', '😁', '😆', '😅', '🤣', '😂', '🙂', '🙃', '😉', '😊', '😇', '🥰', '😍', '🤩', '😘', '😗', '😚', '😋', '😛', '😜', '🤪', '😝', '🤑', '🤗', '🤭', '🤫', '🤔', '🤐', '🤨', '😐', '😑', '😶', '😏', '😒', '🙄', '😬', '🤥', '😌', '😔', '😪', '😮‍💨', '🤤', '😴', '😷', '🤒', '🤕', '🤢', '🤧', '🥵', '🥶', '🥴', '😵', '🤯', '🤠', '🥳', '😎', '🤓', '🧐', '😈', '👿', '👻', '💀', '☠️', '👽', '🤖', '🎃'],
  'Gestures': ['👍', '👎', '👊', '✊', '🤛', '🤜', '👏', '🙌', '👐', '🤲', '🤝', '🙏', '✌️', '🤞', '🤟', '🤘', '👌', '🤌', '🤏', '👈', '👉', '👆', '👇', '☝️', '✋', '🤚', '🖐️', '🖖', '👋', '🤙', '💪', '🦾', '🖕'],
  'Hearts': ['❤️', '🧡', '💛', '💚', '💙', '💜', '🖤', '🤍', '🤎', '💔', '❣️', '💕', '💞', '💓', '💗', '💖', '💘', '💝'],
  'Objects': ['🎮', '🎯', '🎲', '🎸', '🎨', '🚀', '⚡', '🔥', '🌟', '🌈', '🌙', '☀️', '🌸', '🍀', '💎', '🎭', '🏆', '🥇', '🎪', '🎬', '🎧', '🎤', '🎵', '🎶'],
} as const;

interface EmojiPickerProps {
  anchor: RefObject<HTMLElement | null>;
  onSelect: (emoji: string) => void;
  onClose: () => void;
}

function EmojiPicker({ anchor, onSelect, onClose }: EmojiPickerProps) {
  return (
    <Popover anchor={anchor} label="Emoji" onClose={onClose}>
      <div className="h-[300px] max-h-[45vh] w-[376px] max-w-full space-y-3 overflow-y-auto overscroll-contain p-3 lg:w-[348px]">
        {Object.entries(EMOJI_CATEGORIES).map(([category, emojis]) => (
          <section key={category}>
            <h3 className="pb-1 text-caption font-semibold text-secondary">{category}</h3>
            <div className="grid grid-cols-8">
              {emojis.map((emoji) => (
                <button
                  key={emoji}
                  type="button"
                  aria-label={emoji}
                  onClick={() => onSelect(emoji)}
                  className="flex h-11 items-center justify-center rounded-sm text-[24px] leading-none hover:bg-surface-secondary lg:h-10 lg:text-[22px]"
                >
                  {emoji}
                </button>
              ))}
            </div>
          </section>
        ))}
      </div>
    </Popover>
  );
}

export default EmojiPicker;
