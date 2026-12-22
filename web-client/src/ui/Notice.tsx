import type { ReactNode } from 'react';
import { cx } from './cx.ts';
import { WarningIcon, type Icon } from './icons.tsx';

const TONES = {
  neutral: { box: 'bg-surface-secondary', icon: 'text-secondary' },
  accent: { box: 'tint-accent', icon: 'text-accent' },
  success: { box: 'tint-success', icon: 'text-success' },
  warning: { box: 'tint-warning', icon: 'text-warning' },
  danger: { box: 'tint-danger', icon: 'text-danger' },
} as const;

interface NoticeProps {
  tone?: keyof typeof TONES;
  icon?: Icon;
  /** Reaches both edges of its pane, as a bar does. */
  isBar?: boolean;
  role?: 'status' | 'alert';
  children: ReactNode;
  trailing?: ReactNode;
}

export function Notice({ tone = 'danger', icon: Icon = WarningIcon, isBar, role, children, trailing }: NoticeProps) {
  return (
    <div role={role} className={cx('flex items-start gap-2 text-small text-primary', isBar ? 'shrink-0 border-b border-separator px-(--pane-margin) py-2' : 'rounded-md px-3 py-2.5', TONES[tone].box)}>
      <Icon aria-hidden className={cx('mt-px size-4 shrink-0', TONES[tone].icon)} />
      <div className="min-w-0 flex-1 break-words">{children}</div>
      {trailing}
    </div>
  );
}
