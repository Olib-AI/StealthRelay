import { useRef, useState, type ReactNode, type RefObject } from 'react';
import { Check } from 'lucide-react';
import { useConnectionStore } from '../stores/connection.ts';
import { usePoolSummary } from '../hooks/usePool.ts';
import { useTheme } from '../hooks/useTheme.ts';
import { protectionOf } from '../view-model/pool.ts';
import { StatusDot } from '../ui/Badge.tsx';
import { Popover, PopoverItem } from '../ui/Popover.tsx';
import { AutoIcon, MoonIcon, ProfileIcon, ShieldAlertIcon, ShieldIcon, SunIcon, type Icon } from '../ui/icons.tsx';
import { cx } from '../ui/cx.ts';

const APPEARANCES = [
  { value: 'light', label: 'Light', icon: SunIcon },
  { value: 'system', label: 'Auto', icon: AutoIcon },
  { value: 'dark', label: 'Dark', icon: MoonIcon },
] as const;

interface BarButtonProps {
  ref?: RefObject<HTMLButtonElement | null>;
  icon: Icon;
  label: string;
  className?: string;
  isOpen?: boolean;
  onClick: () => void;
}

function BarButton({ ref, icon: Icon, label, className = 'text-menu-bar', isOpen, onClick }: BarButtonProps) {
  return (
    <button
      ref={ref}
      type="button"
      aria-label={label}
      title={label}
      aria-expanded={isOpen}
      onClick={onClick}
      className={cx('flex h-full w-10 pointer-coarse:w-11 items-center justify-center rounded-sm hover:bg-menu-bar-capsule', isOpen && 'bg-menu-bar-capsule', className)}
    >
      <Icon aria-hidden className="size-[17px]" />
    </button>
  );
}

interface MenuBarProps {
  isInPool: boolean;
  /** The front window's name. */
  title: string | null;
  onOpenPool: () => void;
  onOpenProfile: () => void;
}

/** The app's status bar: the pool where the app has its workspace, then the front window. */
function MenuBar({ isInPool, title, onOpenPool, onOpenProfile }: MenuBarProps) {
  const pool = usePoolSummary();
  const security = useConnectionStore((s) => s.security);
  const { theme, setTheme } = useTheme();
  const [open, setOpen] = useState<'appearance' | 'protection' | null>(null);
  const appearanceRef = useRef<HTMLButtonElement>(null);
  const protectionRef = useRef<HTMLButtonElement>(null);
  const protection = isInPool ? protectionOf(security) : null;
  const toggle = (menu: 'appearance' | 'protection') => setOpen(open === menu ? null : menu);

  let menu: ReactNode = null;
  if (open === 'appearance') {
    menu = (
      <Popover anchor={appearanceRef} label="Appearance" onClose={() => setOpen(null)}>
        <div className="w-44 p-1">
          {APPEARANCES.map(({ value, label, icon: Icon }) => (
            <PopoverItem key={value} icon={<Icon aria-hidden className="size-4" />} isChosen={theme === value} onClick={() => { setTheme(value); setOpen(null); }}>
              <span className="flex-1">{label}</span>
              {theme === value && <Check aria-hidden className="size-4 text-accent" />}
            </PopoverItem>
          ))}
        </div>
      </Popover>
    );
  } else if (open === 'protection') {
    menu = (
      <Popover anchor={protectionRef} label="Protection" onClose={() => setOpen(null)}>
        <div role="status" className="w-[280px] space-y-1 p-3.5">
          <p className="flex items-center gap-2 text-body font-semibold">
            <StatusDot tone={protection?.tone ?? 'neutral'} />
            {protection?.label ?? 'Not Connected'}
          </p>
          <p className="text-small text-secondary">
            {protection?.detail ?? 'Messages in a pool are end-to-end encrypted. Join one to start chatting.'}
          </p>
        </div>
      </Popover>
    );
  }

  return (
    <header className="relative z-30 shrink-0 bg-menu-bar pt-[env(safe-area-inset-top)] text-menu-bar">
      <h1 className="sr-only">StealthRelay</h1>
      <div className="flex h-menu-bar items-center gap-2.5 pr-1 pl-3">
        <img src="/logo.png" alt="" draggable={false} className="size-6 shrink-0" />
        <button
          type="button"
          onClick={onOpenPool}
          title="Open Connection Pool"
          className="relative flex min-w-0 shrink items-center gap-1.5 rounded-full bg-menu-bar-capsule px-2.5 py-1 text-caption font-medium after:absolute after:-inset-x-1 after:-inset-y-2.5"
        >
          <StatusDot tone={pool.tone} />
          <span className="truncate">{pool.capsule}</span>
        </button>
        {title && <span className="hidden min-w-0 truncate font-mono text-caption font-medium md:inline">{title}</span>}
        <div className="ml-auto flex h-full shrink-0 items-center">
          <BarButton ref={appearanceRef} icon={MoonIcon} label="Appearance" isOpen={open === 'appearance'} onClick={() => toggle('appearance')} />
          <BarButton
            ref={protectionRef}
            icon={protection && protection.tone !== 'success' ? ShieldAlertIcon : ShieldIcon}
            label={protection ? `Protection: ${protection.label}` : 'Protection'}
            className={protection?.tone === 'warning' ? 'text-warning' : protection?.tone === 'danger' ? 'text-danger' : undefined}
            isOpen={open === 'protection'}
            onClick={() => toggle('protection')}
          />
          <BarButton icon={ProfileIcon} label="Edit Profile" onClick={onOpenProfile} />
        </div>
      </div>
      {menu}
    </header>
  );
}

export default MenuBar;
