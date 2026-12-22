import { ChevronRight } from 'lucide-react';
import { usePoolStore } from '../stores/pool.ts';
import { cx } from '../ui/cx.ts';
import Avatar from './Avatar.tsx';

/** One's own name and avatar: at the very bottom of the pool's sidebar, or a capsule where there is none. */
function ProfileRow({ isCapsule, onClick }: { isCapsule?: boolean; onClick: () => void }) {
  const profile = usePoolStore((s) => s.userProfile);
  return (
    <button
      type="button"
      onClick={onClick}
      className={cx(
        'flex min-w-0 items-center gap-2.5 text-left',
        isCapsule
          ? 'max-w-full rounded-full border border-border bg-surface py-1.5 pr-3 pl-2 hover:border-border-strong'
          : 'w-full shrink-0 border-t border-separator px-3 py-2 -outline-offset-2 hover:bg-surface-secondary',
      )}
    >
      <Avatar emoji={profile.avatarEmoji} colorIndex={profile.avatarColorIndex} size="sm" />
      <span className="min-w-0 flex-1">
        <span className="block truncate text-body leading-[19px]">{profile.displayName}</span>
        <span className="block text-caption text-secondary">Edit Profile</span>
      </span>
      <ChevronRight aria-hidden className="size-4 shrink-0 text-tertiary" />
    </button>
  );
}

export default ProfileRow;
