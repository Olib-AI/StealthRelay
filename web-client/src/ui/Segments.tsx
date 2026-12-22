import { UnreadBadge } from './Badge.tsx';
import { cx } from './cx.ts';
import type { Icon } from './icons.tsx';

interface Segment<Value extends string> {
  value: Value;
  label: string;
  icon: Icon;
  unread?: number;
}

interface SegmentsProps<Value extends string> {
  label: string;
  options: readonly Segment<Value>[];
  value: Value;
  onChange: (value: Value) => void;
  /** Symbols only, as wide as they are. Otherwise equal parts of the whole width. */
  isCompact?: boolean;
}

/** One of a few: the chosen one is tinted. */
export function Segments<Value extends string>({ label, options, value, onChange, isCompact }: SegmentsProps<Value>) {
  return (
    <div role="group" aria-label={label} className={cx('flex gap-1', isCompact ? 'shrink-0 rounded-md border border-border bg-surface-secondary p-px' : 'flex-1')}>
      {options.map(({ value: own, label: name, icon: Icon, unread = 0 }) => {
        const isChosen = own === value;
        return (
          <button
            key={own}
            type="button"
            aria-pressed={isChosen}
            aria-label={isCompact ? name : undefined}
            title={isCompact ? name : undefined}
            onClick={() => onChange(own)}
            className={cx(
              'flex items-center justify-center gap-2 text-body font-semibold',
              isCompact ? 'min-h-target w-11 rounded-sm lg:w-10' : 'min-h-target flex-1 rounded-md',
              isChosen ? 'tint-accent text-accent' : 'text-secondary hover:text-primary',
            )}
          >
            <Icon aria-hidden className="size-4 shrink-0" />
            {!isCompact && name}
            {!isCompact && <UnreadBadge count={unread} />}
          </button>
        );
      })}
    </div>
  );
}
