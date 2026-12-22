import { useEffect, useState } from 'react';

/** Less than this is a browser bar coming or going, not a keyboard. */
const MIN_KEYBOARD_HEIGHT = 120;

function isTyping(): boolean {
  const field = document.activeElement;
  return field instanceof HTMLTextAreaElement || (field instanceof HTMLInputElement && field.type === 'text');
}

/**
 * Keeps the page to the part of the window that can be seen. iOS lays its keyboard over the page and
 * tells only `visualViewport`; `dvh` does not change. Returns whether the on-screen keyboard is up.
 */
export function useViewport(): boolean {
  const [isKeyboardUp, setIsKeyboardUp] = useState(false);

  useEffect(() => {
    const viewport = window.visualViewport;
    if (!viewport) return;
    const style = document.documentElement.style;
    let full = { width: 0, height: 0 };
    function update() {
      // Pinched in: the visible part is smaller because it is magnified, not because something covers it.
      if (!viewport || viewport.scale > 1.01) return;
      const covered = Math.max(0, window.innerHeight - viewport.height - viewport.offsetTop);
      style.setProperty('--app-height', `${viewport.height}px`);
      style.setProperty('--app-top', `${viewport.offsetTop}px`);
      style.setProperty('--keyboard-height', `${covered}px`);
      if (viewport.width !== full.width) full = { width: viewport.width, height: viewport.height };
      full.height = Math.max(full.height, viewport.height);
      setIsKeyboardUp(isTyping() && matchMedia('(pointer: coarse)').matches && full.height - viewport.height > MIN_KEYBOARD_HEIGHT);
    }
    update();
    viewport.addEventListener('resize', update);
    viewport.addEventListener('scroll', update);
    return () => {
      viewport.removeEventListener('resize', update);
      viewport.removeEventListener('scroll', update);
      for (const name of ['--app-height', '--app-top', '--keyboard-height']) style.removeProperty(name);
    };
  }, []);

  return isKeyboardUp;
}
