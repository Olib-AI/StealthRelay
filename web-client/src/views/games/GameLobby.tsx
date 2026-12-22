import { ArrowLeft, Swords, X, Check, Play, CircleDot, Zap, Crown, Dice5 } from 'lucide-react';
import { v4 as uuidv4 } from 'uuid';
import { useGameStore } from '../../stores/game.ts';
import { useConnectionStore } from '../../stores/connection.ts';
import { usePoolStore } from '../../stores/pool.ts';
import { transport } from '../../transport/websocket.ts';
import { appleTimestamp } from '../../utils/time.ts';
import type { GameControlPayload, GameInvitation, GameInvitationResponse, MultiplayerGameSession, GamePlayer } from '../../protocol/messages.ts';
import { base64Encode } from '../../utils/base64.ts';
import Avatar from '../../components/Avatar.tsx';

const textEncoder = new TextEncoder();

const GAMES = [
  { type: 'connect_four' as const, name: 'Connect Four', color: 'var(--game-one)', description: 'Drop pieces and get 4 in a row', players: '2 players' },
  { type: 'chain_reaction' as const, name: 'Chain Reaction', color: 'var(--orb-3)', description: 'Strategic orb placement with chain explosions', players: '2-4 players' },
  { type: 'chess' as const, name: 'Chess', color: 'var(--chess-dark)', description: 'Classic chess', players: '2 players' },
  { type: 'ludo' as const, name: 'Ludo', color: 'var(--ludo-green)', description: 'Classic board game: race your tokens home', players: '2-4 players' },
] as const;

interface GameLobbyProps {
  onBack: () => void;
  onStartGame: (type: 'connect_four' | 'chain_reaction' | 'chess' | 'ludo') => void;
}

function GameLobby({ onBack, onStartGame }: GameLobbyProps) {
  const pendingInvitation = useGameStore((s) => s.pendingInvitation);
  const currentSession = useGameStore((s) => s.currentSession);
  const isGameActive = useGameStore((s) => s.isGameActive);
  const activeGameType = useGameStore((s) => s.activeGameType);
  const localPeerId = useConnectionStore((s) => s.localPeerId);
  const peers = usePoolStore((s) => s.peers);
  const userProfile = usePoolStore((s) => s.userProfile);

  function handleInvite(gameType: 'connect_four' | 'chain_reaction' | 'chess' | 'ludo') {
    if (!localPeerId) return;

    const sessionID = uuidv4().toUpperCase();
    const invitationID = uuidv4().toUpperCase();

    // Create local session as host
    const hostPlayer: GamePlayer = {
      id: localPeerId,
      name: userProfile.displayName,
      playerIndex: 0,
      isHost: true,
      isReady: true,
      colorIndex: userProfile.avatarColorIndex,
      profile: {
        displayName: userProfile.displayName,
        avatarEmoji: userProfile.avatarEmoji,
        avatarColorIndex: userProfile.avatarColorIndex,
      },
    };

    const session: MultiplayerGameSession = {
      sessionID,
      gameType,
      hostPeerID: localPeerId,
      hostName: userProfile.displayName,
      players: [hostPlayer],
      state: 'waiting',
      createdAt: appleTimestamp(),
    };

    useGameStore.getState().setSession(session);

    const invitation: GameInvitation = {
      invitationID,
      gameType,
      hostPeerID: localPeerId,
      hostName: userProfile.displayName,
      sessionID,
      timestamp: appleTimestamp(),
    };

    const invData = base64Encode(textEncoder.encode(JSON.stringify(invitation)));

    const controlPayload: GameControlPayload = {
      controlType: 'invite',
      gameType,
      sessionID,
      data: invData,
    };

    transport.sendGameControl(controlPayload, null);
  }

  function handleAcceptInvitation() {
    if (!pendingInvitation || !localPeerId) return;

    // Create local session as joiner
    const joinerPlayer: GamePlayer = {
      id: localPeerId,
      name: userProfile.displayName,
      playerIndex: 1,
      isHost: false,
      isReady: true,
      colorIndex: userProfile.avatarColorIndex,
      profile: {
        displayName: userProfile.displayName,
        avatarEmoji: userProfile.avatarEmoji,
        avatarColorIndex: userProfile.avatarColorIndex,
      },
    };

    const session: MultiplayerGameSession = {
      sessionID: pendingInvitation.sessionID,
      gameType: pendingInvitation.gameType,
      hostPeerID: pendingInvitation.hostPeerID,
      hostName: pendingInvitation.hostName,
      players: [
        {
          id: pendingInvitation.hostPeerID,
          name: pendingInvitation.hostName,
          playerIndex: 0,
          isHost: true,
          isReady: true,
          colorIndex: 0,
        },
        joinerPlayer,
      ],
      state: 'waiting',
      createdAt: pendingInvitation.timestamp,
    };

    useGameStore.getState().setSession(session);

    const response: GameInvitationResponse = {
      invitationID: pendingInvitation.invitationID,
      accepted: true,
      responderPeerID: localPeerId,
      responderName: userProfile.displayName,
    };

    const respData = base64Encode(textEncoder.encode(JSON.stringify(response)));

    const controlPayload: GameControlPayload = {
      controlType: 'invite_response',
      gameType: pendingInvitation.gameType as GameControlPayload['gameType'],
      sessionID: pendingInvitation.sessionID,
      data: respData,
    };

    transport.sendGameControl(controlPayload, [pendingInvitation.hostPeerID]);
    useGameStore.getState().clearInvitation();

    // Send ready status
    const readyPayload: GameControlPayload = {
      controlType: 'ready',
      gameType: pendingInvitation.gameType as GameControlPayload['gameType'],
      sessionID: pendingInvitation.sessionID,
    };
    transport.sendGameControl(readyPayload, [pendingInvitation.hostPeerID]);
  }

  function handleDeclineInvitation() {
    if (!pendingInvitation || !localPeerId) return;

    const response: GameInvitationResponse = {
      invitationID: pendingInvitation.invitationID,
      accepted: false,
      responderPeerID: localPeerId,
      responderName: userProfile.displayName,
    };

    const respData = base64Encode(textEncoder.encode(JSON.stringify(response)));

    const controlPayload: GameControlPayload = {
      controlType: 'invite_response',
      gameType: pendingInvitation.gameType as GameControlPayload['gameType'],
      sessionID: pendingInvitation.sessionID,
      data: respData,
    };

    transport.sendGameControl(controlPayload, [pendingInvitation.hostPeerID]);
    useGameStore.getState().clearInvitation();
  }

  function handleStartGame() {
    const session = useGameStore.getState().currentSession;
    if (!session || !localPeerId) return;

    // Update session state to playing
    const playingSession: MultiplayerGameSession = {
      ...session,
      state: 'playing',
    };

    useGameStore.getState().setSession(playingSession);
    useGameStore.getState().setGameActive(true);
    useGameStore.getState().setActiveGameType(session.gameType as 'connect_four' | 'chain_reaction' | 'chess' | 'ludo');

    // Broadcast start to all peers
    const startData = base64Encode(textEncoder.encode(JSON.stringify(playingSession)));
    const controlPayload: GameControlPayload = {
      controlType: 'start',
      gameType: session.gameType as GameControlPayload['gameType'],
      sessionID: session.sessionID,
      data: startData,
    };
    transport.sendGameControl(controlPayload, null);
  }

  // If game is active, redirect to game
  if (isGameActive && activeGameType) {
    onStartGame(activeGameType as 'connect_four' | 'chain_reaction' | 'chess' | 'ludo');
    return null;
  }

  const isHost = currentSession?.hostPeerID === localPeerId;
  const canStart = currentSession && currentSession.players.length >= 2 && isHost;

  return (
    <div className="flex-1 flex flex-col min-h-0 bg-background">
      {/* Top bar */}
      <div className="flex min-h-header shrink-0 items-center gap-3 border-b border-separator bg-background-secondary px-4">
        <button type="button" aria-label="Back" onClick={onBack} className="flex size-target items-center justify-center text-accent">
          <ArrowLeft className="h-5 w-5" />
        </button>
        <Swords className="h-4 w-4 text-secondary" />
        <span className="text-heading font-semibold text-primary">Games</span>
      </div>

      {/* Invitation modal */}
      {pendingInvitation && (
        <div className="fixed inset-0 z-50 bg-scrim flex items-center justify-center p-4">
          <div className="rounded-md w-full max-w-sm p-5 space-y-4 animate-appear bg-surface">
            <h3 className="text-heading font-semibold text-center text-primary">Game Invitation</h3>
            <div className="flex items-center justify-center gap-3">
              {(() => {
                const host = peers.find((p) => p.peerId === pendingInvitation.hostPeerID);
                return host ? <Avatar emoji={host.avatarEmoji} colorIndex={host.avatarColorIndex} /> : null;
              })()}
              <div>
                <p className="text-body text-primary">{pendingInvitation.hostName}</p>
                <p className="text-small text-secondary">wants to play {pendingInvitation.gameType.replace('_', ' ')}</p>
              </div>
            </div>
            <div className="flex gap-3">
              <button
                type="button"
                onClick={handleDeclineInvitation}
                className="flex-1 flex items-center justify-center gap-1.5 py-3 rounded-md border border-border bg-surface-secondary text-body font-semibold"
              >
                <X className="h-4 w-4" /> Decline
              </button>
              <button
                type="button"
                onClick={handleAcceptInvitation}
                className="flex-1 flex items-center justify-center gap-1.5 py-3 bg-accent text-on-accent rounded-md text-body font-semibold transition-colors"
              >
                <Check className="h-4 w-4" /> Accept
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Game waiting room */}
      {currentSession && currentSession.state === 'waiting' && (
        <div className="px-4 py-4 space-y-3" style={{ backgroundColor: 'var(--surface)', borderBottomWidth: '1px', borderBottomStyle: 'solid', borderBottomColor: 'var(--separator)' }}>
          <p className="text-body text-center text-secondary">
            {currentSession.players.length < 2
              ? `Waiting for players to join ${currentSession.gameType.replace('_', ' ')}...`
              : `Ready to play ${currentSession.gameType.replace('_', ' ')}!`}
          </p>
          <div className="flex justify-center gap-3">
            {currentSession.players.map((p) => {
              const peer = peers.find((pe) => pe.peerId === p.id);
              return (
                <div key={p.id} className="flex items-center gap-1.5 text-caption text-secondary">
                  <Avatar emoji={peer?.avatarEmoji ?? p.profile?.avatarEmoji ?? '😀'} colorIndex={peer?.avatarColorIndex ?? p.colorIndex} size="sm" />
                  <span className="text-small text-primary">{p.id === localPeerId ? 'You' : (peer?.displayName ?? p.name)}</span>
                  <span className={`h-2 w-2 rounded-full ${p.isReady ? 'bg-success' : 'bg-warning'}`} />
                </div>
              );
            })}
          </div>
          {canStart && (
            <button
              type="button"
              onClick={handleStartGame}
              className="w-full flex items-center justify-center gap-2 py-3 bg-accent text-on-accent text-body font-semibold rounded-md transition-colors"
            >
              <Play className="h-4 w-4" /> Start Game
            </button>
          )}
        </div>
      )}

      {/* Game cards */}
      <div className="flex-1 overflow-y-auto px-4 pt-4 pb-6" style={{ paddingBottom: 'max(env(safe-area-inset-bottom, 0px), 24px)' }}>
        <p className="text-small font-semibold mb-3 px-1 text-tertiary">
          Choose a game
        </p>
        <div className="grid grid-cols-[repeat(auto-fill,minmax(min(100%,340px),1fr))] gap-3">
          {GAMES.map((game) => (
            <button
              key={game.type}
              type="button"
              onClick={() => handleInvite(game.type)}
              disabled={!!currentSession}
              className="w-full rounded-md p-5 flex items-center gap-4 border border-border text-left enabled:hover:border-border-strong disabled:opacity-50 disabled:cursor-not-allowed bg-surface"
            >
              <div className="h-16 w-16 rounded-md flex items-center justify-center shrink-0" style={{ backgroundColor: `color-mix(in srgb, ${game.color} 12%, transparent)` }}>
                {game.type === 'connect_four' && <CircleDot className="h-7 w-7" style={{ color: game.color }} />}
                {game.type === 'chain_reaction' && <Zap className="h-7 w-7" style={{ color: game.color }} />}
                {game.type === 'chess' && <Crown className="h-7 w-7" style={{ color: game.color }} />}
                {game.type === 'ludo' && <Dice5 className="h-7 w-7" style={{ color: game.color }} />}
              </div>
              <div className="flex-1 min-w-0">
                <h3 className="text-heading font-semibold text-primary">{game.name}</h3>
                <p className="text-body mt-0.5 text-secondary">{game.description}</p>
                <p className="text-caption mt-1.5 font-medium text-tertiary">{game.players}</p>
              </div>
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}

export default GameLobby;
