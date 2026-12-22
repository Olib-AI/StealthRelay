import { useEffect, useLayoutEffect, useRef, useState, type ReactNode, type RefObject } from 'react';
import { createPortal } from 'react-dom';

const GAP = 6;
const MARGIN = 8;

interface PopoverProps {
  anchor: RefObject<HTMLElement | null>;
  label: string;
  onClose: () => void;
  children: ReactNode;
}

/** A panel over what opened it: above if there is room, below if not, and never past the page's edge. */
export function Popover({ anchor, label, onClose, children }: PopoverProps) {
  const ref = useRef<HTMLDivElement>(null);
  const [place, setPlace] = useState<{ left: number; top: number } | null>(null);

  useLayoutEffect(() => {
    function measure() {
      const box = ref.current;
      const from = anchor.current?.getBoundingClientRect();
      if (!box || !from) return;
      const { offsetWidth: width, offsetHeight: height } = box;
      const above = from.top - GAP - height;
      setPlace({
        left: Math.max(MARGIN, Math.min(from.left, window.innerWidth - width - MARGIN)),
        top: above >= MARGIN ? above : Math.max(MARGIN, Math.min(from.bottom + GAP, window.innerHeight - height - MARGIN)),
      });
    }
    measure();
    window.addEventListener('resize', measure);
    return () => window.removeEventListener('resize', measure);
  }, [anchor]);

  // It stands at the end of the page, so the keyboard is taken there, and back when it closes.
  useLayoutEffect(() => {
    const box = ref.current;
    const opener = anchor.current;
    if (document.activeElement === opener) box?.focus({ preventScroll: true });
    return () => { if (box?.contains(document.activeElement)) opener?.focus({ preventScroll: true }); };
  }, [anchor]);

  useEffect(() => {
    function handlePointer(event: PointerEvent) {
      const target = event.target as Node;
      if (!ref.current?.contains(target) && !anchor.current?.contains(target)) onClose();
    }
    function handleKey(event: KeyboardEvent) {
      if (event.key === 'Tab') {
        const box = ref.current;
        if (!box?.contains(document.activeElement)) return;
        const stops = [...box.querySelectorAll<HTMLElement>('button, input, [href]')];
        const isAtEnd = event.shiftKey ? [box, stops[0]].includes(document.activeElement as HTMLElement) : document.activeElement === (stops.at(-1) ?? box);
        if (!isAtEnd) return;
        event.preventDefault();
      } else if (event.key !== 'Escape') return;
      event.stopPropagation();
      onClose();
      anchor.current?.focus();
    }
    document.addEventListener('pointerdown', handlePointer);
    document.addEventListener('keydown', handleKey, true);
    return () => {
      document.removeEventListener('pointerdown', handlePointer);
      document.removeEventListener('keydown', handleKey, true);
    };
  }, [anchor, onClose]);

  return createPortal(
    <div
      ref={ref}
      role="group"
      tabIndex={-1}
      aria-label={label}
      className="animate-appear fixed z-40 outline-none max-w-[calc(100vw-16px)] rounded-md border border-border bg-surface-elevated text-primary shadow-floating"
      style={place ?? { left: 0, top: 0 }}
    >
      {children}
    </div>,
    document.body,
  );
}

/** One line of a popover that is a menu. */
export function PopoverItem({ icon, isChosen, children, onClick }: { icon: ReactNode; isChosen?: boolean; children: ReactNode; onClick: () => void }) {
  return (
    <button
      type="button"
      aria-pressed={isChosen}
      onClick={onClick}
      className="flex min-h-target w-full items-center gap-2.5 rounded-sm px-2.5 text-left text-body whitespace-nowrap hover:bg-surface-secondary"
    >
      <span className={isChosen ? 'text-accent' : 'text-secondary'}>{icon}</span>
      {children}
    </button>
  );
}
