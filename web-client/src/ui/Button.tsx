import type { ComponentProps, ReactNode } from 'react';
import { cx } from './cx.ts';
import type { Icon } from './icons.tsx';

const KINDS = {
  primary: 'border border-transparent enabled:bg-accent enabled:text-on-accent disabled:border-border disabled:bg-surface-secondary disabled:text-tertiary',
  secondary: 'border border-border bg-surface-secondary text-primary enabled:hover:border-border-strong disabled:text-tertiary',
  destructive: 'border border-transparent bg-danger text-on-danger',
} as const;

const SIZES = {
  regular: 'min-h-[max(var(--target),40px)] gap-2 px-4 text-body',
  compact: 'min-h-target gap-1.5 px-3 text-small max-lg:px-3.5 max-lg:text-body',
} as const;

interface ButtonProps extends ComponentProps<'button'> {
  kind?: keyof typeof KINDS;
  size?: keyof typeof SIZES;
  icon?: Icon;
  children: ReactNode;
}

/** SUIButton: as wide as its label. A narrow window may stretch it with `className`. */
export function Button({ kind = 'primary', size = 'regular', icon: Icon, className, children, ...rest }: ButtonProps) {
  return (
    <button
      type="button"
      className={cx(
        'inline-flex shrink-0 items-center justify-center rounded-md py-1.5 font-semibold whitespace-nowrap',
        'transition-[opacity,border-color,transform] duration-100 enabled:active:scale-98 enabled:active:opacity-85',
        SIZES[size],
        KINDS[kind],
        className,
      )}
      {...rest}
    >
      {Icon && <Icon aria-hidden className="size-4 shrink-0" />}
      {children}
    </button>
  );
}

interface IconButtonProps extends Omit<ComponentProps<'button'>, 'children'> {
  icon: Icon;
  /** Read out, and shown as the tooltip. */
  label: string;
  tone?: 'quiet' | 'accent' | 'danger';
  isActive?: boolean;
}

/** SUIHeaderButton. */
export function IconButton({ icon: Icon, label, tone = 'quiet', isActive, className, ...rest }: IconButtonProps) {
  return (
    <button
      type="button"
      aria-label={label}
      title={label}
      className={cx(
        'inline-flex size-target shrink-0 items-center justify-center rounded-md transition-colors duration-100',
        'enabled:hover:bg-surface-secondary enabled:active:opacity-70 disabled:opacity-50',
        isActive || tone === 'accent' ? 'text-accent' : tone === 'danger' ? 'text-danger' : 'text-secondary',
        isActive && 'tint-accent',
        className,
      )}
      {...rest}
    >
      <Icon aria-hidden className="size-[18px]" />
    </button>
  );
}

/** Words that act, in a header or beside a field. */
export function TextButton({ icon: Icon, className, children, ...rest }: Omit<ButtonProps, 'kind' | 'size'>) {
  return (
    <button
      type="button"
      className={cx('inline-flex min-h-target shrink-0 items-center gap-1.5 rounded-md px-2.5 text-small font-semibold whitespace-nowrap text-accent hover:bg-surface-secondary active:opacity-70', className)}
      {...rest}
    >
      {Icon && <Icon aria-hidden className="size-4 shrink-0" />}
      {children}
    </button>
  );
}
