import { cx } from '../ui/cx.ts';
import { APPS } from './apps.ts';
import type { AppId, Windows } from './windows.ts';

interface DockProps {
  apps: readonly AppId[];
  windows: Windows;
  /** Messages waiting in Pool Chat. */
  unread: number;
  onOpen: (id: AppId) => void;
}

/** What runs has a line under it, and a dot while its window is put away here. */
function Dock({ apps, windows, unread, onOpen }: DockProps) {
  return (
    <nav aria-label="Dock" className="relative z-20 flex shrink-0 justify-center pb-[max(8px,env(safe-area-inset-bottom))] short:pb-1">
      <ul className="flex gap-2 rounded-[16px] border border-dock-border bg-dock px-[10px] pt-[7px] pb-[11px] short:pt-1 short:pb-2.5 shadow-floating">
        {apps.map((id) => {
          const { name, icon: AppIcon, color } = APPS[id];
          const { isOpen, isMinimized } = windows.states[id];
          const count = id === 'chat' ? unread : 0;
          return (
            <li key={id} className="relative">
              <button
                type="button"
                id={`dock-${id}`}
                aria-label={`${name}${count > 0 ? `, ${count} unread` : ''}${isMinimized ? ', minimized' : ''}`}
                onClick={() => onOpen(id)}
                className="peer flex size-11 items-center justify-center rounded-[10px] border border-(--app-tile-border) text-(--app-symbol) transition-transform duration-150 hover:scale-108 active:scale-95"
                style={{ backgroundColor: color }}
              >
                <AppIcon aria-hidden className="size-[22px]" />
              </button>
              <span
                aria-hidden
                className="pointer-events-none absolute bottom-[calc(100%+14px)] left-1/2 -translate-x-1/2 rounded-full border border-dock-border bg-dock px-2.5 py-1 text-caption font-medium whitespace-nowrap text-primary opacity-0 transition-opacity peer-focus-visible:opacity-100 peer-hover:opacity-100 pointer-coarse:hidden"
              >
                {name}
              </span>
              {count > 0 ? (
                <span aria-hidden className="pointer-events-none absolute -top-1.5 -right-1.5 flex h-[18px] min-w-[18px] items-center justify-center rounded-full bg-danger px-1 text-[11px] leading-none font-semibold text-on-danger tabular-nums">
                  {count > 99 ? '99+' : count}
                </span>
              ) : isMinimized && (
                <span aria-hidden className="pointer-events-none absolute -top-1 -right-1 size-2.5 rounded-full border-2 border-dock bg-warning" />
              )}
              {isOpen && <span aria-hidden className={cx('absolute -bottom-[6px] left-1/2 h-[2px] -translate-x-1/2 rounded-full bg-accent', isMinimized ? 'w-2' : 'w-5')} />}
            </li>
          );
        })}
      </ul>
    </nav>
  );
}

export default Dock;
