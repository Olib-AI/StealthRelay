import type { ReactNode } from 'react';
import { cx } from './cx.ts';
import type { Icon } from './icons.tsx';

const TONES = {
  neutral: 'tint-neutral text-secondary',
  accent: 'tint-accent text-accent',
  success: 'tint-success text-success',
  warning: 'tint-warning text-warning',
  danger: 'tint-danger text-danger',
} as const;

export type Tone = keyof typeof TONES;

const DOTS: Record<Tone, string> = {
  neutral: 'bg-border-strong',
  accent: 'bg-accent',
  success: 'bg-success',
  warning: 'bg-warning',
  danger: 'bg-danger',
};

/** SUIBadge. */
export function Badge({ tone = 'neutral', icon: Icon, children }: { tone?: Tone; icon?: Icon; children: ReactNode }) {
  return (
    <span className={cx('inline-flex shrink-0 items-center gap-1 rounded-full px-2 py-0.5 text-caption font-medium whitespace-nowrap', TONES[tone])}>
      {Icon && <Icon aria-hidden className="size-3" />}
      {children}
    </span>
  );
}

/** The state is always said in words beside it. */
export function StatusDot({ tone }: { tone: Tone }) {
  return <span aria-hidden className={cx('size-2 shrink-0 rounded-full', DOTS[tone])} />;
}

/** What waits in a conversation. */
export function UnreadBadge({ count }: { count: number }) {
  if (count <= 0) return null;
  return (
    <span
      aria-label={`${count} unread`}
      className="inline-flex h-[18px] min-w-[18px] shrink-0 items-center justify-center rounded-full bg-accent px-1.5 text-caption font-semibold text-on-accent tabular-nums"
    >
      {count > 99 ? '99+' : count}
    </span>
  );
}
