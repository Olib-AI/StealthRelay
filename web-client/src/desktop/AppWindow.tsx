import { useMemo, useRef, type CSSProperties, type PointerEvent, type ReactNode } from 'react';
import { Maximize, Minimize, Minus, X } from 'lucide-react';
import type { Icon } from '../ui/icons.tsx';
import { cx } from '../ui/cx.ts';
import { APPS } from './apps.ts';
import { WindowContext } from './window-context.ts';
import type { AppId, Frame } from './windows.ts';

/** From here on text keeps the wider margin, as in the app. */
const ROOMY_WIDTH = 520;

interface AppWindowProps {
  id: AppId;
  frame: Frame;
  /** Higher is nearer. */
  level: number;
  isShown: boolean;
  isFocused: boolean;
  isMaximized: boolean;
  isWide: boolean;
  canMove: boolean;
  hasTitleBar: boolean;
  onFocus: () => void;
  onClose: () => void;
  onMinimize: () => void;
  onToggleMaximized: () => void;
  onMove: (x: number, y: number) => void;
  /** What has to be known before anything in it, under the title bar. */
  notice?: ReactNode;
  children: ReactNode;
}

/** The round buttons of a wide window: close, minimize, maximize. */
function Light({ icon: Icon, label, color, isFocused, onClick }: { icon: Icon; label: string; color: string; isFocused: boolean; onClick: () => void }) {
  return (
    <button type="button" aria-label={label} title={label} onClick={onClick} className="group/light flex h-full w-[28px] items-center justify-center pointer-coarse:w-11">
      <span
        className={cx(
          'flex size-[15px] items-center justify-center rounded-full border border-(--light-ring) text-(--light-symbol) transition-[filter] group-hover/light:brightness-110',
          !isFocused && 'bg-(--text-tertiary)/45',
        )}
        style={isFocused ? { backgroundColor: color } : undefined}
      >
        <Icon aria-hidden className="size-[9px] [stroke-width:3.4]" />
      </span>
    </button>
  );
}

/** The thin symbols of a narrow one: minimize, maximize, close. */
function Control({ icon: Icon, label, className, onClick }: { icon: Icon; label: string; className: string; onClick: () => void }) {
  return (
    <button type="button" aria-label={label} title={label} onClick={onClick} className={cx('flex h-title-bar w-11 items-center justify-center hover:bg-surface-secondary', className)}>
      <Icon aria-hidden className="size-[15px]" />
    </button>
  );
}

function AppWindow({
  id, frame, level, isShown, isFocused, isMaximized, isWide, canMove, hasTitleBar, onFocus, onClose, onMinimize, onToggleMaximized, onMove, notice, children,
}: AppWindowProps) {
  const { name, icon: AppIcon, color } = APPS[id];
  const info = useMemo(() => ({ width: frame.width, isWide }), [frame.width, isWide]);
  const grip = useRef<{ x: number; y: number } | null>(null);
  const zoomLabel = isMaximized ? 'Restore window size' : 'Maximize window';
  const ZoomIcon = isMaximized ? Minimize : Maximize;

  function handleGrab(event: PointerEvent<HTMLElement>) {
    if (!canMove || isMaximized || event.button !== 0 || (event.target as Element).closest('button')) return;
    event.currentTarget.setPointerCapture(event.pointerId);
    grip.current = { x: event.clientX - frame.x, y: event.clientY - frame.y };
  }

  const title = (
    <h2 className={cx('flex min-w-0 items-center gap-2 text-small font-medium', isFocused ? 'text-title-bar' : 'text-tertiary')}>
      <span className={cx('shrink-0', !isFocused && 'opacity-55')} style={{ color }}><AppIcon aria-hidden className="size-4" /></span>
      <span className="truncate">{name}</span>
    </h2>
  );

  return (
    <section
      id={`window-${id}`}
      aria-label={name}
      tabIndex={-1}
      onPointerDownCapture={onFocus}
      onFocusCapture={onFocus}
      className={cx(
        'animate-window absolute flex flex-col overflow-hidden border border-window-border bg-background outline-none',
        isMaximized ? 'rounded-none border-x-0 border-t-0' : isWide ? 'rounded-window-wide' : 'rounded-window',
        isFocused ? 'shadow-window' : 'shadow-window-unfocused',
        !isShown && 'hidden',
      )}
      style={{ left: frame.x, top: frame.y, width: frame.width, height: frame.height, zIndex: level, '--pane-margin': frame.width < ROOMY_WIDTH ? '14px' : '24px' } as CSSProperties}
    >
      {hasTitleBar && <header
        onPointerDown={handleGrab}
        onPointerMove={(event) => { if (grip.current) onMove(event.clientX - grip.current.x, event.clientY - grip.current.y); }}
        onPointerUp={() => { grip.current = null; }}
        onPointerCancel={() => { grip.current = null; }}
        onDoubleClick={(event) => { if (!(event.target as Element).closest('button')) onToggleMaximized(); }}
        className={cx(
          'relative flex h-title-bar shrink-0 items-center border-b border-separator',
          isFocused ? 'bg-title-bar' : 'bg-title-bar-unfocused',
          canMove && !isMaximized && 'touch-none',
        )}
      >
        {isWide ? (
          <>
            <div className="flex h-full pl-2">
              <Light icon={X} label="Close window" color="var(--light-close)" isFocused={isFocused} onClick={onClose} />
              <Light icon={Minus} label="Minimize window" color="var(--light-minimize)" isFocused={isFocused} onClick={onMinimize} />
              <Light icon={ZoomIcon} label={zoomLabel} color="var(--light-zoom)" isFocused={isFocused} onClick={onToggleMaximized} />
            </div>
            <div className="pointer-events-none absolute inset-0 flex items-center justify-center px-28">{title}</div>
          </>
        ) : (
          <>
            <div className="min-w-0 flex-1 pl-3">{title}</div>
            <Control icon={Minus} label="Minimize window" className="text-control-minimize" onClick={onMinimize} />
            <Control icon={ZoomIcon} label={zoomLabel} className="text-control-maximize" onClick={onToggleMaximized} />
            <Control icon={X} label="Close window" className="text-control-close" onClick={onClose} />
          </>
        )}
      </header>}
      {notice}
      <WindowContext value={info}>
        <div className="relative flex min-h-0 flex-1 flex-col">{children}</div>
      </WindowContext>
    </section>
  );
}

export default AppWindow;
