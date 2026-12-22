import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  closeWindow, homeFrame, initialWindows, minimizeWindow, moveWindow, openWindow, shownWindows, toggleMaximized, windowFrame,
  type AppId, type Frame, type Size, type Windows,
} from '../src/desktop/windows.ts';

const DESKTOP: Size = { width: 1440, height: 798 };
const APPS: readonly AppId[] = ['pool', 'chat', 'games', 'settings'];
/** From the smallest page that has windows beside each other to the largest screen looked at. */
const AREAS: readonly Size[] = [{ width: 760, height: 420 }, { width: 820, height: 1050 }, { width: 1000, height: 600 }, DESKTOP, { width: 2560, height: 1330 }];

function frameOf(windows: Windows, id: AppId, area: Size = DESKTOP): Frame {
  return windowFrame(id, windows.states[id], area, false);
}

/** How much of the title bar, 38 px high at least, can be taken hold of. */
function reachable(frame: Frame, area: Size): { width: number; height: number } {
  return {
    width: Math.min(area.width, frame.x + frame.width) - Math.max(0, frame.x),
    height: Math.min(area.height, frame.y + 38) - Math.max(0, frame.y),
  };
}

test('on a large screen both apps are open, on a phone the pool is', () => {
  const wide = initialWindows(false);
  assert.deepEqual(shownWindows(wide, false), ['chat', 'pool']);
  const phone = initialWindows(true);
  assert.deepEqual(shownWindows(phone, true), ['pool']);
  assert.equal(phone.states.chat.isOpen, false);
});

test('the pool and the chat fill the desktop with even gaps', () => {
  for (const area of AREAS) {
    const pool = homeFrame('pool', area, false);
    const chat = homeFrame('chat', area, false);
    const gap = pool.x;
    assert.equal(pool.y, gap);
    assert.equal(chat.x - (pool.x + pool.width), gap);
    assert.equal(area.width - (chat.x + chat.width), gap);
    assert.equal(area.height - (pool.y + pool.height), gap);
    assert.equal(chat.height, pool.height);
    assert.ok(pool.width >= 320 && chat.width >= 320, `${area.width}: ${pool.width} and ${chat.width}`);
  }
});

test('on a phone a window has the whole width', () => {
  const area = { width: 390, height: 722 };
  for (const id of APPS) {
    const frame = homeFrame(id, area, true);
    assert.equal(frame.width, 378);
    assert.equal(frame.height, 710);
  }
});

test('a drag moves a window and never resizes it', () => {
  for (const id of APPS) {
    const start = openWindow(initialWindows(false), id);
    const before = frameOf(start, id);
    for (const [x, y] of [[200, 90], [-5000, -5000], [5000, 5000], [before.x, before.y]] as const) {
      const after = frameOf(moveWindow(start, id, x, y, DESKTOP), id);
      assert.equal(after.width, before.width);
      assert.equal(after.height, before.height);
    }
    const near = frameOf(moveWindow(start, id, before.x + 30, before.y + 20, DESKTOP), id);
    assert.deepEqual([near.x, near.y], [before.x + 30, before.y + 20]);
  }
});

test('however far it is dragged, 44 px of the title bar stay in reach', () => {
  for (const area of AREAS) {
    for (const id of APPS) {
      const start = openWindow(initialWindows(false), id);
      for (const [x, y] of [[-9999, 0], [9999, 0], [0, -9999], [0, 9999], [9999, 9999], [-9999, -9999]] as const) {
        const { width, height } = reachable(frameOf(moveWindow(start, id, x, y, area), id, area), area);
        assert.ok(width >= 44 && height >= 38, `${id} at ${x},${y} in ${area.width}: ${width}x${height}`);
      }
    }
  }
});

test('a window dragged to a corner is still in reach after the browser gets smaller', () => {
  const large = { width: 2560, height: 1330 };
  for (const id of APPS) {
    const moved = moveWindow(openWindow(initialWindows(false), id), id, 9999, 9999, large);
    for (const area of AREAS) {
      const { width, height } = reachable(frameOf(moved, id, area), area);
      assert.ok(width >= 44 && height >= 38, `${id} in ${area.width}: ${width}x${height}`);
    }
  }
});

test('what lies past the edge is not saved up: dragging back moves it at once', () => {
  const far = moveWindow(initialWindows(false), 'pool', 9999, 0, DESKTOP);
  const at = frameOf(far, 'pool');
  assert.equal(frameOf(moveWindow(far, 'pool', at.x - 10, at.y, DESKTOP), 'pool').x, at.x - 10);
});

test('opening or touching a window brings it to the front, and changes nothing if it is there', () => {
  const start = initialWindows(false);
  const chat = openWindow(start, 'chat');
  assert.deepEqual(shownWindows(chat, false), ['pool', 'chat']);
  assert.equal(openWindow(chat, 'chat'), chat);
});

test('a minimized window is out of sight, keeps its place and comes back in front', () => {
  const moved = moveWindow(initialWindows(false), 'chat', 300, 60, DESKTOP);
  const away = minimizeWindow(moved, 'chat');
  assert.deepEqual(shownWindows(away, false), ['pool']);
  assert.equal(away.states.chat.isOpen, true);
  const back = openWindow(away, 'chat');
  assert.deepEqual(shownWindows(back, false), ['pool', 'chat']);
  assert.deepEqual(frameOf(back, 'chat'), frameOf(moved, 'chat'));
});

test('a maximized window covers the desktop and what is behind it, and goes back where it was', () => {
  const moved = moveWindow(initialWindows(false), 'pool', 100, 40, DESKTOP);
  const large = toggleMaximized(moved, 'pool');
  assert.deepEqual(frameOf(large, 'pool'), { x: 0, y: 0, ...DESKTOP });
  assert.deepEqual(shownWindows(large, false), ['pool']);
  // What is opened after it stands in front of it.
  assert.deepEqual(shownWindows(openWindow(large, 'settings'), false), ['pool', 'settings']);
  assert.deepEqual(frameOf(toggleMaximized(large, 'pool'), 'pool'), frameOf(moved, 'pool'));
  // Minimized and brought back, it is still as large.
  assert.deepEqual(frameOf(openWindow(minimizeWindow(large, 'pool'), 'pool'), 'pool'), { x: 0, y: 0, ...DESKTOP });
});

test('a closed window opens in its place again', () => {
  const moved = toggleMaximized(moveWindow(initialWindows(false), 'chat', 700, 300, DESKTOP), 'chat');
  const closed = closeWindow(moved, 'chat');
  assert.deepEqual(shownWindows(closed, false), ['pool']);
  assert.deepEqual(frameOf(openWindow(closed, 'chat'), 'chat'), homeFrame('chat', DESKTOP, false));
});

test('on a phone only the front window is shown, and closing it shows the one before', () => {
  const both = openWindow(initialWindows(true), 'chat');
  assert.deepEqual(shownWindows(both, true), ['chat']);
  assert.deepEqual(shownWindows(closeWindow(both, 'chat'), true), ['pool']);
  assert.deepEqual(shownWindows(minimizeWindow(minimizeWindow(both, 'chat'), 'pool'), true), []);
});
