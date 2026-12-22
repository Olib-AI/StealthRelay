import { cx } from '../ui/cx.ts';

const SIZES = {
  xs: 'size-[22px] text-[12px]',
  sm: 'size-[30px] text-[16px]',
  md: 'size-9 text-[19px]',
  lg: 'size-[72px] text-[38px]',
} as const;

interface AvatarProps {
  emoji: string;
  colorIndex: number;
  size?: keyof typeof SIZES;
  /** Shows a dot: here, or gone. */
  isHere?: boolean;
  className?: string;
}

/** Someone's emoji on the color they picked. The name is always beside it, so it is not read out. */
function Avatar({ emoji, colorIndex, size = 'md', isHere, className }: AvatarProps) {
  return (
    <span aria-hidden className={cx('relative inline-flex shrink-0', className)}>
      <span
        className={cx('flex items-center justify-center rounded-full leading-none', SIZES[size])}
        style={{ backgroundColor: `var(--avatar-${((colorIndex % 8) + 8) % 8})` }}
      >
        {emoji}
      </span>
      {isHere !== undefined && (
        <span className={cx('absolute -right-0.5 -bottom-0.5 size-[11px] rounded-full border-2 border-background-secondary', isHere ? 'bg-success' : 'bg-border-strong')} />
      )}
    </span>
  );
}

export default Avatar;
