import { useEffect, useId, useRef, type ReactNode } from 'react';
import { X } from 'lucide-react';
import { IconButton } from './Button.tsx';
import { cx } from './cx.ts';

interface DialogProps {
  title: string;
  onClose: () => void;
  children: ReactNode;
  /** Its actions, at the end. */
  footer?: ReactNode;
  /** A click beside it closes it: right for something to read, wrong for something half typed. */
  closesOnOutsideClick?: boolean;
  size?: 'small' | 'medium';
  headerActions?: ReactNode;
}

/**
 * The browser's own modal dialog, which keeps the keyboard inside, closes on Escape and hides the page
 * from a screen reader. In a narrow window it comes up from the bottom, above the on-screen keyboard.
 */
export function Dialog({ title, onClose, children, footer, closesOnOutsideClick, size = 'medium', headerActions }: DialogProps) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();

  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    const before = document.activeElement;
    if (!dialog.open) dialog.showModal();
    return () => {
      dialog.close();
      if (before instanceof HTMLElement && before.isConnected) before.focus();
    };
  }, []);

  return (
    <dialog
      ref={ref}
      aria-labelledby={titleId}
      onCancel={(event) => {
        event.preventDefault();
        onClose();
      }}
      onClick={(event) => {
        if (closesOnOutsideClick && event.target === ref.current) onClose();
      }}
      className={cx(
        'fixed m-0 w-full max-w-none overflow-hidden bg-transparent p-0 text-primary',
        'inset-x-0 top-auto bottom-(--keyboard-height,0px) max-h-[calc(var(--app-height,100dvh)-24px)]',
        'md:inset-0 md:m-auto md:h-fit md:max-h-[min(720px,calc(100dvh-48px))]',
        size === 'small' ? 'md:max-w-[400px]' : 'md:max-w-[480px]',
      )}
    >
      <div className="animate-sheet flex max-h-[inherit] flex-col rounded-t-lg border border-window-border bg-background pb-safe shadow-floating md:rounded-window-wide">
        <div className="flex min-h-header shrink-0 items-center gap-2 border-b border-separator bg-background-secondary py-1 pr-2 pl-4">
          <h2 id={titleId} className="min-w-0 flex-1 truncate text-body font-semibold">{title}</h2>
          {headerActions}
          <IconButton icon={X} label="Close" onClick={onClose} />
        </div>
        <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain p-4">{children}</div>
        {footer && <div className="flex flex-wrap items-center justify-end gap-2 border-t border-separator bg-background-secondary px-4 py-3">{footer}</div>}
      </div>
    </dialog>
  );
}
