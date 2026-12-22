import { useCallback, useEffect, useState, type ReactNode } from 'react';
import { useChatStore } from './stores/chat.ts';
import { useConnectionStore } from './stores/connection.ts';
import { useGameStore } from './stores/game.ts';
import { GAMES_ENABLED } from './protocol/features.ts';
import { effectiveView, type AppView } from './view-state.ts';
import { watchDelivery } from './view-model/delivery.ts';
import { useElementSize } from './hooks/useElementSize.ts';
import { useKeyboardFocus } from './hooks/useKeyboardFocus.ts';
import { useIsShort, useIsStacked, useIsWide } from './hooks/useMediaQuery.ts';
import { useViewport } from './hooks/useViewport.ts';
import AppWindow from './desktop/AppWindow.tsx';
import Dock from './desktop/Dock.tsx';
import MenuBar from './desktop/MenuBar.tsx';
import { APPS } from './desktop/apps.ts';
import {
  closeWindow, initialWindows, minimizeWindow, moveWindow, openWindow, shownWindows, toggleMaximized, windowFrame, type AppId, type Windows,
} from './desktop/windows.ts';
import ChatNotification from './components/ChatNotification.tsx';
import ErrorBoundary from './components/ErrorBoundary.tsx';
import GameChatOverlay from './components/GameChatOverlay.tsx';
import GameInvitationBanner from './components/GameInvitationBanner.tsx';
import LeaveDialog from './components/LeaveDialog.tsx';
import ProfileDialog from './components/ProfileDialog.tsx';
import SecurityBanner from './components/SecurityBanner.tsx';
import CallView from './views/CallView.tsx';
import { ChatView, NoChatView } from './views/ChatView.tsx';
import JoinView from './views/JoinView.tsx';
import LobbyView from './views/LobbyView.tsx';
import SettingsView from './views/SettingsView.tsx';
import ChainReaction from './views/games/ChainReaction.tsx';
import Chess from './views/games/Chess.tsx';
import ConnectFour from './views/games/ConnectFour.tsx';
import GameLobby from './views/games/GameLobby.tsx';
import Ludo from './views/games/Ludo.tsx';
import { Button } from './ui/Button.tsx';
import { StateView } from './ui/StateView.tsx';
import { WarningIcon } from './ui/icons.tsx';

const GAME_NAMES: Record<string, string> = {
  connect_four: 'Connect Four',
  chain_reaction: 'Chain Reaction',
  chess: 'Chess',
  ludo: 'Ludo',
};

const DOCK: readonly AppId[] = GAMES_ENABLED ? ['pool', 'chat', 'games', 'settings'] : ['pool', 'chat', 'settings'];
/** Their order on the page never changes. Which one is in front is a matter of `zIndex`. */
const WINDOWS: readonly AppId[] = ['pool', 'chat', 'games', 'settings'];

/** After the page has drawn: what gets the keyboard may only just have appeared. */
function focusSoon(id: string) {
  requestAnimationFrame(() => {
    const element = document.getElementById(id);
    if (element && !element.contains(document.activeElement)) element.focus({ preventScroll: true });
  });
}

/** Better than a blank page: whatever failed to draw, the pool connection is still up. */
function Fallback({ onRecover }: { onRecover: () => void }) {
  return (
    <div role="alert" className="flex min-h-0 flex-1 items-center justify-center overflow-y-auto bg-background p-6">
      <StateView icon={WarningIcon} title="Something here couldn't be shown." text="You are still in the pool. Going back clears the messages on this page.">
        <Button onClick={onRecover}>Back to the pool</Button>
      </StateView>
    </div>
  );
}

/** A small StealthOS desktop: Connection Pool and Pool Chat beside each other, or one at a time on a phone. */
function App() {
  const status = useConnectionStore((s) => s.status);
  const isGameActive = useGameStore((s) => s.isGameActive);
  const activeGameType = useGameStore((s) => s.activeGameType);
  const unread = useChatStore((s) => s.unreadGroup + Object.values(s.unreadPrivate).reduce((sum, count) => sum + count, 0));
  const isStacked = useIsStacked();
  const isWide = useIsWide() && !isStacked;
  const isKeyboardUp = useViewport();
  /** The keyboard has left so little that only what is being written and answered stays. */
  const isCramped = useIsShort() && isKeyboardUp;
  const [areaRef, area] = useElementSize();
  const [windows, setWindows] = useState<Windows>(() => initialWindows(isStacked));
  const [gameView, setGameView] = useState<AppView>('game_lobby');
  const [dialog, setDialog] = useState<'profile' | 'leave' | null>(null);
  useKeyboardFocus();
  useEffect(watchDelivery, []);

  const isInPool = effectiveView('lobby', status, { isGameActive, activeGameType }) !== 'join';
  const shownGame = effectiveView(gameView, status, { isGameActive, activeGameType });

  const [before, setBefore] = useState({ isInPool, isStacked });
  if (before.isInPool !== isInPool || before.isStacked !== isStacked) {
    setBefore({ isInPool, isStacked });
    if (before.isInPool && !isInPool) {
      // Out of the pool: whatever was asked there is settled, and Connection Pool says why.
      if (dialog === 'leave') setDialog(null);
      setWindows(openWindow(windows, 'pool'));
    } else if (before.isStacked && !isStacked && !windows.states.chat.isOpen) {
      // There is room for both now.
      setWindows({ ...openWindow(windows, 'chat'), order: windows.order });
    }
  }

  const shown = shownWindows(windows, isStacked);
  const front = shown.at(-1) ?? null;
  const isChatShown = isInPool && shown.includes('chat');
  /** What protects the pool is said once, where someone looks at it. */
  const noticeIn = !isInPool ? null : (['chat', 'pool'] as const).find((id) => shown.includes(id)) ?? front ?? 'desktop';

  const open = useCallback((id: AppId) => {
    setWindows((current) => openWindow(current, id));
    focusSoon(`window-${id}`);
  }, []);

  function handleClose(id: AppId) {
    setWindows(closeWindow(windows, id));
    focusSoon(`dock-${id}`);
  }

  function handleMinimize(id: AppId) {
    setWindows(minimizeWindow(windows, id));
    focusSoon(`dock-${id}`);
  }

  const openChat = useCallback((kind: 'group' | 'private', peerId?: string) => {
    useChatStore.getState().setCurrentView(kind);
    useChatStore.getState().setSelectedPrivatePeerId(kind === 'private' ? (peerId ?? null) : null);
    open('chat');
  }, [open]);
  const openGroup = useCallback(() => openChat('group'), [openChat]);
  const openPerson = useCallback((peerId: string) => openChat('private', peerId), [openChat]);
  const openPrivateChats = useCallback(() => openChat('private'), [openChat]);

  function openGames() {
    setGameView('game_lobby');
    open('games');
  }

  const editProfile = () => setDialog('profile');
  const backToGames = () => setGameView('game_lobby');
  const gamesLabel = isGameActive && activeGameType ? `Return to ${GAME_NAMES[activeGameType] ?? activeGameType}` : 'Play Games';
  // A game keeps its board while someone looks at something else.
  const game = (type: AppView, board: ReactNode) =>
    isGameActive && activeGameType === type && <div className={shownGame === type ? 'flex min-h-0 flex-1 flex-col' : 'hidden'}>{board}</div>;

  const contents: Record<AppId, ReactNode> = {
    pool: isInPool ? (
      <LobbyView onOpenGroup={openGroup} onOpenPerson={openPerson} gamesLabel={gamesLabel} onGames={openGames} onEditProfile={editProfile} onLeave={() => setDialog('leave')} />
    ) : <JoinView onEditProfile={editProfile} />,
    // Only there while it can be seen: messages count as read, and the microphone may be on, only then.
    chat: isChatShown ? <ChatView onOpenGroup={openGroup} onOpenPerson={openPerson} onOpenPrivateChats={openPrivateChats} />
      : isInPool ? null : <NoChatView onOpenPool={() => open('pool')} />,
    games: isInPool && (
      <>
        {shownGame === 'game_lobby' && <GameLobby onBack={() => open('pool')} onStartGame={setGameView} />}
        {game('connect_four', <ConnectFour onBack={backToGames} />)}
        {game('chain_reaction', <ChainReaction onBack={backToGames} />)}
        {game('chess', <Chess onBack={backToGames} />)}
        {game('ludo', <Ludo onBack={backToGames} />)}
      </>
    ),
    settings: <SettingsView onEditProfile={editProfile} />,
  };

  function recover() {
    useChatStore.getState().clearMessages();
    open('pool');
  }

  return (
    <ErrorBoundary fallback={<div className="flex h-full"><Fallback onRecover={recover} /></div>}>
      <div className="wallpaper flex h-full flex-col">
        {!isCramped && <MenuBar isInPool={isInPool} title={front && APPS[front].name} onOpenPool={() => open('pool')} onOpenProfile={editProfile} />}
        <main ref={areaRef} className="relative min-h-0 flex-1">
          {area && WINDOWS.filter((id) => windows.states[id].isOpen).map((id) => (
            <AppWindow
              key={id}
              id={id}
              frame={windowFrame(id, windows.states[id], area, isStacked)}
              level={windows.order.indexOf(id) + 1}
              isShown={shown.includes(id)}
              isFocused={front === id}
              isMaximized={windows.states[id].isMaximized}
              isWide={isWide}
              canMove={!isStacked}
              hasTitleBar={!isCramped}
              onFocus={() => setWindows((current) => (current.states[id].isMinimized ? current : openWindow(current, id)))}
              onClose={() => handleClose(id)}
              onMinimize={() => handleMinimize(id)}
              onToggleMaximized={() => setWindows(toggleMaximized(windows, id))}
              onMove={(x, y) => setWindows((current) => moveWindow(current, id, x, y, area))}
              notice={noticeIn === id && <SecurityBanner />}
            >
              <ErrorBoundary fallback={<Fallback onRecover={recover} />}>{contents[id]}</ErrorBoundary>
            </AppWindow>
          ))}
          {noticeIn === 'desktop' && <div className="absolute inset-x-0 top-0 bg-background"><SecurityBanner /></div>}
          {isInPool && <ChatNotification currentView={isChatShown ? 'chat' : 'lobby'} onNavigateToChat={openChat} />}
          {isInPool && <GameInvitationBanner onNavigateToGames={openGames} />}
          {isInPool && isGameActive && front === 'games' && <GameChatOverlay />}
        </main>
        {!(isStacked && isKeyboardUp) && <Dock apps={DOCK} windows={windows} unread={isInPool ? unread : 0} onOpen={open} />}
        <CallView />
      </div>
      {dialog === 'profile' && <ProfileDialog onClose={() => setDialog(null)} />}
      {dialog === 'leave' && <LeaveDialog onClose={() => setDialog(null)} />}
    </ErrorBoundary>
  );
}

export default App;
