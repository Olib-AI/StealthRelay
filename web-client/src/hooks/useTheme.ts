import { useSyncExternalStore } from 'react';

export type Theme = 'system' | 'light' | 'dark';

const STORAGE_KEY = 'stealth_theme';

function getStoredTheme(): Theme {
  const stored = localStorage.getItem(STORAGE_KEY);
  return stored === 'light' || stored === 'dark' ? stored : 'system';
}

/** index.css does the rest: without the attribute, the system decides. */
function applyTheme(theme: Theme): void {
  const root = document.documentElement;
  if (theme === 'system') root.removeAttribute('data-theme');
  else root.setAttribute('data-theme', theme);
  // The browser's own bars follow the menu bar.
  const bar = getComputedStyle(root).getPropertyValue('--menu-bar-background').trim();
  const metas = document.querySelectorAll<HTMLMetaElement>('meta[name="theme-color"]');
  metas.forEach((meta) => {
    meta.dataset.system ??= meta.content;
    meta.content = theme === 'system' ? meta.dataset.system : bar;
  });
}

/** Before the first drawing, so a chosen theme doesn't come in late. */
export function applyStoredTheme(): void {
  applyTheme(getStoredTheme());
}

const listeners = new Set<() => void>();

function setTheme(next: Theme): void {
  if (next === 'system') localStorage.removeItem(STORAGE_KEY);
  else localStorage.setItem(STORAGE_KEY, next);
  applyTheme(next);
  listeners.forEach((listener) => listener());
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

/** The menu bar and Settings both show and set it. */
export function useTheme() {
  return { theme: useSyncExternalStore(subscribe, getStoredTheme), setTheme };
}
