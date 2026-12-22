import { createContext, use } from 'react';

interface WindowInfo {
  /** Of this window, not of the page: what is in it is laid out by this. */
  width: number;
  /** The app's form for a large screen: sidebars and one header row. Otherwise its form for a phone. */
  isWide: boolean;
}

export const WindowContext = createContext<WindowInfo>({ width: 0, isWide: false });

export function useWindow(): WindowInfo {
  return use(WindowContext);
}
