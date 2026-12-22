import { useCallback, useSyncExternalStore } from 'react';

export function useMediaQuery(query: string): boolean {
  const subscribe = useCallback((onChange: () => void) => {
    const list = window.matchMedia(query);
    list.addEventListener('change', onChange);
    return () => list.removeEventListener('change', onChange);
  }, [query]);
  return useSyncExternalStore(subscribe, () => window.matchMedia(query).matches);
}

/** Too narrow, or a phone on its side. */
const STACKED = '(max-width: 759px), (max-height: 479px)';

/** One window at a time, with the whole width. Otherwise they stand beside each other. */
export function useIsStacked(): boolean {
  return useMediaQuery(STACKED);
}

/** A phone on its side, or a small one with its keyboard up. */
export function useIsShort(): boolean {
  return useMediaQuery('(max-height: 479px)');
}

/** The app's form for a large screen. The same width as `lg` in index.css. */
export function useIsWide(): boolean {
  return useMediaQuery('(min-width: 1000px)');
}

/** Whether a field may take the keyboard unasked: on a touch screen that raises it over the page. */
export function hasPointer(): boolean {
  return window.matchMedia('(hover: hover) and (pointer: fine)').matches;
}
