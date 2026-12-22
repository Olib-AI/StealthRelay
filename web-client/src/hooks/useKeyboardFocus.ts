import { useEffect } from 'react';

/**
 * Marks the page while someone moves through it with Tab. The message field has the keyboard most of the
 * time, so it shows its ring to whoever just got there that way, not to whoever is writing.
 */
export function useKeyboardFocus(): void {
  useEffect(() => {
    const root = document.documentElement;
    function handleKey(event: KeyboardEvent) {
      if (event.key === 'Tab') root.setAttribute('data-keyboard', '');
    }
    function clear() {
      root.removeAttribute('data-keyboard');
    }
    document.addEventListener('keydown', handleKey, true);
    document.addEventListener('pointerdown', clear, true);
    document.addEventListener('input', clear, true);
    return () => {
      document.removeEventListener('keydown', handleKey, true);
      document.removeEventListener('pointerdown', clear, true);
      document.removeEventListener('input', clear, true);
    };
  }, []);
}
