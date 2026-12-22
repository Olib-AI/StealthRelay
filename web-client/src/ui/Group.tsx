import type { ReactNode } from 'react';
import { ChevronRight } from 'lucide-react';
import { cx } from './cx.ts';
import type { Icon } from './icons.tsx';

interface GroupProps {
  title?: ReactNode;
  /** At the right end of the title: how many there are. */
  trailing?: ReactNode;
  /** Settings head their groups in small spaced capitals, the pool in plain words. */
  isSetting?: boolean;
  footer?: ReactNode;
  children: ReactNode;
}

/** SUIGroupedSection: a card with hairlines that start after the icon. */
export function Group({ title, trailing, isSetting, footer, children }: GroupProps) {
  return (
    <section>
      {title !== undefined && (
        <h3 className={cx('flex items-baseline gap-3 px-1 pb-1.5 text-caption text-secondary', isSetting ? 'tracking-[0.06em] uppercase' : 'font-semibold')}>
          <span className="flex-1">{title}</span>
          {trailing !== undefined && <span className="font-normal text-tertiary tabular-nums">{trailing}</span>}
        </h3>
      )}
      <ul className="overflow-hidden rounded-md border border-border bg-surface">{children}</ul>
      {footer && <p className="px-1 pt-1.5 text-caption text-tertiary">{footer}</p>}
    </section>
  );
}

const TILES = {
  accent: 'tint-accent text-accent',
  neutral: 'bg-surface-secondary text-secondary',
  success: 'tint-success text-success',
  warning: 'tint-warning text-warning',
} as const;

/** The symbol of a row, in its tinted square. */
export function IconTile({ icon: Icon, tone = 'accent' }: { icon: Icon; tone?: keyof typeof TILES }) {
  return (
    <span aria-hidden className={cx('flex size-[30px] shrink-0 items-center justify-center rounded-sm', TILES[tone])}>
      <Icon className="size-4" />
    </span>
  );
}

interface GroupRowProps {
  leading: ReactNode;
  title: ReactNode;
  detail?: ReactNode;
  /** After the words: a value, a switch, a badge. */
  trailing?: ReactNode;
  /** Buttons of its own, beside what the row itself does. */
  actions?: ReactNode;
  onClick?: () => void;
  /** Leads somewhere. */
  hasChevron?: boolean;
  /** Read out for the row, where its words alone don't say what it does. */
  label?: string;
}

/** SUIGroupedRow. */
export function GroupRow({ leading, title, detail, trailing, actions, onClick, hasChevron, label }: GroupRowProps) {
  const content = (
    <>
      <span className="min-w-0 flex-1 py-2">
        <span className="flex min-w-0 items-center gap-1.5 text-body text-primary">{title}</span>
        {detail && <span className="block text-caption text-secondary">{detail}</span>}
      </span>
      {trailing}
      {hasChevron && <ChevronRight aria-hidden className="size-4 shrink-0 text-tertiary" />}
    </>
  );
  const row = 'flex min-h-[52px] min-w-0 flex-1 items-center gap-3 text-left';
  return (
    <li className={cx('group/row relative flex items-stretch', onClick && 'hover:bg-surface-secondary/60')}>
      {onClick ? (
        <button type="button" aria-label={label} onClick={onClick} className={cx(row, 'pl-3.5 -outline-offset-2', actions ? 'pr-0' : 'pr-3.5')}>
          {leading}
          <span className="flex min-w-0 flex-1 items-center gap-3 self-stretch border-separator group-not-first/row:border-t">{content}</span>
        </button>
      ) : (
        <div className={cx(row, 'pl-3.5', actions ? 'pr-0' : 'pr-3.5')}>
          {leading}
          <span className="flex min-w-0 flex-1 items-center gap-3 self-stretch border-separator group-not-first/row:border-t">{content}</span>
        </div>
      )}
      {actions && <span className="flex shrink-0 items-center gap-0.5 border-separator pr-2 pl-1 group-not-first/row:border-t">{actions}</span>}
    </li>
  );
}
