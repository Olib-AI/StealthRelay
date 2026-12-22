import { ChatsIcon, CogIcon, GameIcon, PoolIcon, type Icon } from '../ui/icons.tsx';
import type { AppId } from './windows.ts';

/** Their names, symbols and colors, as in the app. */
export const APPS: Record<AppId, { name: string; icon: Icon; color: string }> = {
  pool: { name: 'Connection Pool', icon: PoolIcon, color: 'var(--app-pool)' },
  chat: { name: 'Pool Chat', icon: ChatsIcon, color: 'var(--app-chat)' },
  games: { name: 'Games', icon: GameIcon, color: 'var(--app-games)' },
  settings: { name: 'Settings', icon: CogIcon, color: 'var(--app-settings)' },
};
