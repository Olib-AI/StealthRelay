import { useEffect, useRef, useState, type ReactNode } from 'react';
import { useWindow } from '../desktop/window-context.ts';
import { IconButton } from './Button.tsx';
import { cx } from './cx.ts';
import { SidebarIcon } from './icons.tsx';

/** From here on the sidebar has room beside the content, as in the app. */
const SIDEBAR_FROM = 680;

interface SplitViewProps {
  /** What the sidebar holds: the name of its button. */
  label: string;
  /** `onChosen` puts a sidebar away that lies over the content. */
  sidebar: (onChosen: () => void) => ReactNode;
  leading: ReactNode;
  title?: string;
  trailing?: ReactNode;
  children: ReactNode;
}

/** PoolDesktopLayout: the sidebar, and beside it one header row over the content. */
export function SplitView({ label, sidebar, leading, title, trailing, children }: SplitViewProps) {
  const { width } = useWindow();
  const hasRoom = width >= SIDEBAR_FROM;
  const [isPutAway, setIsPutAway] = useState(false);
  const [isPanelOpen, setIsPanelOpen] = useState(false);
  const isOpen = hasRoom ? !isPutAway : isPanelOpen;
  const isPanel = isOpen && !hasRoom;
  const panelRef = useRef<HTMLElement>(null);
  const toggleRef = useRef<HTMLButtonElement>(null);
  const closePanel = () => setIsPanelOpen(false);

  // A panel over the content has the keyboard while it is there, and gives it back.
  useEffect(() => {
    if (!isPanel) return;
    const toggle = toggleRef.current;
    panelRef.current?.focus({ preventScroll: true });
    return () => {
      // Only if nothing else has taken it: the panel's rows may have opened something.
      requestAnimationFrame(() => { if (document.activeElement === document.body) toggle?.focus({ preventScroll: true }); });
    };
  }, [isPanel]);

  return (
    <div className="flex min-h-0 flex-1" onKeyDown={(event) => { if (event.key === 'Escape' && isPanel) closePanel(); }}>
      {isPanel && <button type="button" aria-label="Close sidebar" onClick={closePanel} className="animate-appear absolute inset-0 z-10 bg-scrim" />}
      {isOpen && (
        <nav
          ref={panelRef}
          tabIndex={-1}
          aria-label={label}
          className={cx('flex flex-col outline-none border-r border-separator bg-background-secondary', hasRoom ? 'shrink-0' : 'animate-panel absolute inset-y-0 left-0 z-20 shadow-floating')}
          style={{ width: hasRoom ? Math.min(290, Math.max(220, Math.round(width * 0.26))) : Math.min(300, Math.round(width * 0.85)) }}
        >
          {sidebar(closePanel)}
        </nav>
      )}
      <div inert={isPanel} className="flex min-w-0 flex-1 flex-col">
        <div className="grid h-header shrink-0 grid-cols-[minmax(0,1fr)_minmax(0,auto)_minmax(0,1fr)] items-center gap-3 border-b border-separator bg-background-secondary px-2">
          <div className="flex min-w-0 items-center gap-1.5">
            <IconButton ref={toggleRef} icon={SidebarIcon} label={label} aria-expanded={isOpen} onClick={() => (hasRoom ? setIsPutAway(!isPutAway) : setIsPanelOpen(!isPanelOpen))} />
            {leading}
          </div>
          <h3 className="truncate text-body font-semibold">{title}</h3>
          <div className="flex min-w-0 items-center justify-end gap-1">{trailing}</div>
        </div>
        {children}
      </div>
    </div>
  );
}

export function SidebarHeading({ children }: { children: ReactNode }) {
  return <h3 className="px-2 pt-3 pb-1 text-caption font-semibold text-tertiary first:pt-1">{children}</h3>;
}

interface SidebarRowProps {
  leading: ReactNode;
  title: string;
  detail?: string;
  trailing?: ReactNode;
  isSelected?: boolean;
  onClick: () => void;
}

/** SUISidebarRow. */
export function SidebarRow({ leading, title, detail, trailing, isSelected, onClick }: SidebarRowProps) {
  return (
    <button
      type="button"
      aria-current={isSelected ? 'page' : undefined}
      onClick={onClick}
      className={cx(
        'flex w-full items-center gap-2.5 rounded-sm px-2 text-left -outline-offset-2',
        detail === undefined ? 'min-h-[max(var(--target),34px)]' : 'min-h-[max(var(--target),42px)]',
        isSelected ? 'tint-accent' : 'hover:bg-surface-secondary',
      )}
    >
      {leading}
      <span className="min-w-0 flex-1">
        <span className={cx('block truncate text-body', isSelected ? 'font-semibold text-accent' : 'text-primary')}>{title}</span>
        {detail !== undefined && <span className="block truncate text-caption text-secondary">{detail}</span>}
      </span>
      {trailing}
    </button>
  );
}
