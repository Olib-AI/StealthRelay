import type { ReactNode } from 'react';
import type { Icon } from './icons.tsx';

interface StateViewProps {
  icon: Icon;
  title: string;
  text?: ReactNode;
  /** Its buttons, next to each other. */
  children?: ReactNode;
  role?: 'status';
}

/** SUIStateView: where there is nothing to show, what it is about and what to do. */
export function StateView({ icon: Icon, title, text, children, role }: StateViewProps) {
  return (
    <div role={role} className="flex flex-col items-center text-center">
      <span aria-hidden className="tint-accent mb-3.5 flex size-14 items-center justify-center rounded-full text-accent max-lg:size-[72px]">
        <Icon className="size-7 max-lg:size-9" />
      </span>
      <h3 className="text-heading font-semibold text-balance">{title}</h3>
      {text && <p className="mt-1.5 max-w-[44ch] text-body text-balance text-secondary">{text}</p>}
      {children && <div className="mt-4 flex flex-wrap items-center justify-center gap-2">{children}</div>}
    </div>
  );
}

/** Small grey facts under it. */
export function Fact({ icon: Icon, children }: { icon: Icon; children: ReactNode }) {
  return (
    <span className="inline-flex items-center gap-1.5 text-caption text-tertiary">
      <Icon aria-hidden className="size-3.5 shrink-0" />
      {children}
    </span>
  );
}
