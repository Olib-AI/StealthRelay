export type AppId = 'pool' | 'chat' | 'games' | 'settings';

export interface WindowState {
  isOpen: boolean;
  isMinimized: boolean;
  isMaximized: boolean;
  /** How far it was dragged from its place. */
  dx: number;
  dy: number;
}

export interface Windows {
  states: Readonly<Record<AppId, WindowState>>;
  /** Back to front. */
  order: readonly AppId[];
}

export interface Size {
  width: number;
  height: number;
}

export interface Frame extends Size {
  x: number;
  y: number;
}

/** Between two windows, and between a window and the edge of the desktop. */
const GAP = 12;
/** The same where one window has the whole width. */
const NARROW_GAP = 6;
/** So much of a title bar can always be reached. */
const MIN_VISIBLE = 72;
const POOL_WIDTH = { min: 320, max: 760 };
const SETTINGS_SIZE: Size = { width: 560, height: 600 };

const CLOSED: WindowState = { isOpen: false, isMinimized: false, isMaximized: false, dx: 0, dy: 0 };
const OPEN: WindowState = { ...CLOSED, isOpen: true };

/** Both apps where they fit beside each other. Otherwise the pool, which is where everything starts. */
export function initialWindows(isStacked: boolean): Windows {
  return {
    states: { pool: OPEN, chat: isStacked ? CLOSED : OPEN, games: CLOSED, settings: CLOSED },
    order: ['settings', 'games', 'chat', 'pool'],
  };
}

function change(windows: Windows, id: AppId, part: Partial<WindowState>): Windows {
  return { ...windows, states: { ...windows.states, [id]: { ...windows.states[id], ...part } } };
}

function toFront(windows: Windows, id: AppId): Windows {
  return windows.order.at(-1) === id ? windows : { ...windows, order: [...windows.order.filter((other) => other !== id), id] };
}

export function openWindow(windows: Windows, id: AppId): Windows {
  const { isOpen, isMinimized } = windows.states[id];
  return toFront(isOpen && !isMinimized ? windows : change(windows, id, { isOpen: true, isMinimized: false }), id);
}

/** Closing puts it back in its place, so it opens there again. */
export function closeWindow(windows: Windows, id: AppId): Windows {
  return change(windows, id, CLOSED);
}

export function minimizeWindow(windows: Windows, id: AppId): Windows {
  return change(windows, id, { isMinimized: true });
}

export function toggleMaximized(windows: Windows, id: AppId): Windows {
  return toFront(change(windows, id, { isMaximized: !windows.states[id].isMaximized }), id);
}

/** The windows that can be seen, back to front: a maximized one hides what is behind it. */
export function shownWindows(windows: Windows, isStacked: boolean): AppId[] {
  const open = windows.order.filter((id) => windows.states[id].isOpen && !windows.states[id].isMinimized);
  return open.slice(isStacked ? -1 : Math.max(0, open.findLastIndex((id) => windows.states[id].isMaximized)));
}

/** Where a window is before anyone moves it: the pool a third, the chat the rest, no space left over. */
export function homeFrame(id: AppId, area: Size, isStacked: boolean): Frame {
  if (isStacked) {
    return { x: NARROW_GAP, y: NARROW_GAP, width: area.width - 2 * NARROW_GAP, height: area.height - 2 * NARROW_GAP };
  }
  const height = area.height - 2 * GAP;
  if (id === 'settings') {
    const width = Math.min(SETTINGS_SIZE.width, area.width - 2 * GAP);
    const settingsHeight = Math.min(SETTINGS_SIZE.height, height);
    return { x: Math.round((area.width - width) / 2), y: Math.round((area.height - settingsHeight) / 2), width, height: settingsHeight };
  }
  const third = Math.round((area.width - 3 * GAP) / 3);
  const poolWidth = Math.min(POOL_WIDTH.max, Math.max(POOL_WIDTH.min, third));
  if (id === 'pool') return { x: GAP, y: GAP, width: poolWidth, height };
  return { x: poolWidth + 2 * GAP, y: GAP, width: area.width - poolWidth - 3 * GAP, height };
}

/** A drag only moves a window, and never so far that it can't be taken hold of again. */
export function windowFrame(id: AppId, state: WindowState, area: Size, isStacked: boolean): Frame {
  if (state.isMaximized) return { x: 0, y: 0, ...area };
  const home = homeFrame(id, area, isStacked);
  if (isStacked) return home;
  return {
    ...home,
    x: Math.min(area.width - MIN_VISIBLE, Math.max(MIN_VISIBLE - home.width, home.x + state.dx)),
    y: Math.min(area.height - MIN_VISIBLE, Math.max(0, home.y + state.dy)),
  };
}

export function moveWindow(windows: Windows, id: AppId, x: number, y: number, area: Size): Windows {
  const home = homeFrame(id, area, false);
  const moved = change(windows, id, { dx: x - home.x, dy: y - home.y });
  const frame = windowFrame(id, moved.states[id], area, false);
  return change(moved, id, { dx: frame.x - home.x, dy: frame.y - home.y });
}
