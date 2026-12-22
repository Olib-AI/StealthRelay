import { useMemo, useEffect } from 'react';
import { ArrowLeft, RotateCcw, LogOut } from 'lucide-react';
import { useGameStore } from '../../stores/game.ts';
import { useConnectionStore } from '../../stores/connection.ts';
import { usePoolStore } from '../../stores/pool.ts';
import { transport } from '../../transport/websocket.ts';
import { appleTimestamp } from '../../utils/time.ts';
import type { ConnectFourAction, ConnectFourState, ConnectFourCell, GameControlPayload } from '../../protocol/messages.ts';
import Avatar from '../../components/Avatar.tsx';

const ROWS = 6;
const COLS = 7;
// Match iOS: Player 0 = yellow, Player 1 = red
const PLAYER_COLORS = ['var(--game-two)', 'var(--game-one)'] as const;

function createInitialConnectFourState(sessionID: string): ConnectFourState {
  const cells: ConnectFourCell[] = [];
  let id = 0;
  for (let r = 0; r < ROWS; r++) {
    for (let c = 0; c < COLS; c++) {
      cells.push({ id: id++, row: r, column: c, ownerIndex: null });
    }
  }
  return {
    sessionID,
    cells,
    currentPlayerIndex: 0,
    moveCount: 0,
    gameOver: false,
    timestamp: appleTimestamp(),
  };
}

interface ConnectFourProps {
  onBack: () => void;
}

function ConnectFour({ onBack }: ConnectFourProps) {
  const gameState = useGameStore((s) => s.connectFourState);
  const session = useGameStore((s) => s.currentSession);
  const localPeerId = useConnectionStore((s) => s.localPeerId);
  const peers = usePoolStore((s) => s.peers);
  const userProfile = usePoolStore((s) => s.userProfile);

  const localPlayerIndex = useMemo(() => {
    if (!session) return -1;
    const player = session.players.find((p) => p.id === localPeerId);
    return player?.playerIndex ?? -1;
  }, [session, localPeerId]);

  const grid = useMemo(() => {
    const g: (ConnectFourCell | null)[][] = Array.from({ length: ROWS }, () =>
      Array.from({ length: COLS }, () => null),
    );
    if (gameState) {
      for (const cell of gameState.cells) {
        if (g[cell.row]) {
          g[cell.row]![cell.column] = cell;
        }
      }
    }
    return g;
  }, [gameState]);

  const winningSet = useMemo(() => {
    return new Set(gameState?.winningCells ?? []);
  }, [gameState?.winningCells]);

  const isMyTurn = gameState ? gameState.currentPlayerIndex === localPlayerIndex : false;

  function handleColumnClick(col: number) {
    if (!isMyTurn || !gameState || gameState.gameOver) return;

    const currentState = gameState;
    const columnCells = currentState.cells
      .filter((c) => c.column === col && c.ownerIndex === null)
      .sort((a, b) => b.row - a.row);

    if (columnCells.length === 0) return;

    const action: ConnectFourAction = {
      column: col,
      playerIndex: localPlayerIndex,
      moveNumber: currentState.moveCount + 1,
      timestamp: appleTimestamp(),
    };

    transport.sendGameAction(action, null);

    // Apply locally
    const cells = currentState.cells.map((c) => ({ ...c }));
    const target = cells
      .filter((c) => c.column === col && c.ownerIndex === null)
      .sort((a, b) => b.row - a.row)[0];
    if (target) {
      target.ownerIndex = localPlayerIndex;
    }

    const { gameOver, winnerIndex, winningCells } = checkWin(cells);
    const nextPlayer = localPlayerIndex === 0 ? 1 : 0;

    useGameStore.getState().setConnectFourState({
      ...currentState,
      cells,
      currentPlayerIndex: gameOver ? currentState.currentPlayerIndex : nextPlayer,
      moveCount: currentState.moveCount + 1,
      gameOver,
      winnerIndex,
      winningCells,
      timestamp: action.timestamp,
    });

    if (gameOver) {
      // Send final state
      transport.sendGameState({
        ...currentState,
        cells,
        currentPlayerIndex: gameOver ? currentState.currentPlayerIndex : nextPlayer,
        moveCount: currentState.moveCount + 1,
        gameOver,
        winnerIndex,
        winningCells,
      }, null);

      // Game over is communicated via state sync — no system messages needed
    }
  }

  function handleRematch() {
    if (!session) return;
    const controlPayload: GameControlPayload = {
      controlType: 'rematch',
      gameType: 'connect_four',
      sessionID: session.sessionID,
    };
    transport.sendGameControl(controlPayload, null);
    useGameStore.getState().setConnectFourState(
      createInitialConnectFourState(session.sessionID),
    );
  }

  function handleQuit() {
    if (session) {
      const controlPayload: GameControlPayload = {
        controlType: 'forfeit',
        gameType: 'connect_four',
        sessionID: session.sessionID,
      };
      transport.sendGameControl(controlPayload, null);
    }
    useGameStore.getState().setConnectFourState(null);
    useGameStore.getState().setGameActive(false);
    onBack();
  }

  useEffect(() => {
    const store = useGameStore.getState();
    if (!gameState && store.isGameActive && session?.sessionID) {
      store.setConnectFourState(
        createInitialConnectFourState(session.sessionID),
      );
    }
  }, [gameState, session?.sessionID]);

  if (!gameState) return null;

  const currentPlayer = session?.players.find((p) => p.playerIndex === gameState.currentPlayerIndex);
  const winner = gameState.winnerIndex !== undefined ? session?.players.find((p) => p.playerIndex === gameState.winnerIndex) : null;

  return (
    <div className="flex-1 flex flex-col min-h-0">
      {/* Top bar */}
      <div className="flex min-h-header shrink-0 items-center gap-3 border-b border-separator bg-background-secondary px-4">
        <button type="button" aria-label="Back" onClick={onBack} className="flex size-target items-center justify-center text-secondary">
          <ArrowLeft className="h-5 w-5" />
        </button>
        <span className="text-heading">🔴🟡</span>
        <span className="text-small font-medium flex-1 text-primary">Connect Four</span>
        <button type="button" onClick={handleQuit} className="flex min-h-target items-center gap-1 text-small text-danger">
          <LogOut className="h-3.5 w-3.5" /> Leave
        </button>
      </div>

      <div className="flex-1 flex flex-col items-center justify-center p-3 md:p-4 space-y-3 md:space-y-4 overflow-y-auto min-h-0">
        {/* Turn indicator */}
        <div className="flex items-center gap-2 md:gap-3 flex-wrap justify-center">
          {session?.players.map((player) => {
            const peer = peers.find((p) => p.peerId === player.id);
            const isCurrentTurn = gameState.currentPlayerIndex === player.playerIndex;
            const color = PLAYER_COLORS[player.playerIndex] ?? 'var(--border-strong)';
            const isLocal = player.id === localPeerId;

            return (
              <div
                key={player.id}
                className={`flex items-center gap-2 px-3 py-1.5 rounded-lg transition-all ${
                  isCurrentTurn ? 'ring-2' : 'opacity-50'
                }`}
                style={{ borderColor: color, outlineColor: isCurrentTurn ? color : undefined, backgroundColor: isCurrentTurn ? 'var(--surface-secondary)' : undefined }}
              >
                <Avatar
                  emoji={peer?.avatarEmoji ?? player.profile?.avatarEmoji ?? '😀'}
                  colorIndex={peer?.avatarColorIndex ?? player.profile?.avatarColorIndex ?? 0}
                  size="sm"
                />
                <div>
                  <p className="text-caption font-medium text-primary">
                    {isLocal ? userProfile.displayName : (peer?.displayName ?? player.name)}
                  </p>
                  <div className="h-2 w-2 rounded-full" style={{ backgroundColor: color }} />
                </div>
              </div>
            );
          })}
        </div>

        {/* Board */}
        <div className="bg-(--game-board) rounded-md p-1.5 md:p-2 w-full max-w-[min(100%,28rem)]">
          {/* Grid — each cell is a full square button, clicking anywhere in the column works */}
          {grid.map((row, rIdx) => (
            <div key={rIdx} className="grid grid-cols-7">
              {row.map((cell, cIdx) => {
                const isWinning = cell && winningSet.has(cell.id);
                const canDrop = isMyTurn && !gameState.gameOver && grid.some((r) => r[cIdx]?.ownerIndex === null);
                return (
                  <button
                    key={cIdx}
                    type="button"
                    onClick={() => handleColumnClick(cIdx)}
                    disabled={!canDrop}
                    className={`aspect-square p-[3px] md:p-1 ${canDrop ? 'cursor-pointer hover:bg-(--game-board-hover)' : 'cursor-default'}`}
                  >
                    <div className={`w-full h-full rounded-full bg-(--game-hole) flex items-center justify-center ${isWinning ? 'animate-glow' : ''}`}>
                      {cell?.ownerIndex !== null && cell?.ownerIndex !== undefined && (
                        <div
                          className="w-[85%] h-[85%] rounded-full animate-drop"
                          style={{ backgroundColor: PLAYER_COLORS[cell.ownerIndex] ?? 'transparent' }}
                        />
                      )}
                    </div>
                  </button>
                );
              })}
            </div>
          ))}
        </div>

        {/* Status */}
        {!gameState.gameOver && currentPlayer && (
          <p className="text-small text-secondary">
            {currentPlayer.id === localPeerId ? 'Your turn' : `${currentPlayer.name}'s turn`}
          </p>
        )}

        {/* Game over overlay */}
        {gameState.gameOver && (
          <div className="rounded-lg border border-border bg-surface p-5 text-center space-y-3 animate-appear">
            <h3 className="text-heading font-bold text-primary">
              {winner
                ? winner.id === localPeerId
                  ? 'You won! 🎉'
                  : `${winner.name} wins!`
                : 'Draw!'}
            </h3>
            <div className="flex gap-3 justify-center">
              <button
                type="button"
                onClick={handleRematch}
                className="flex min-h-target items-center gap-1.5 rounded-md bg-accent px-4 text-body font-semibold text-on-accent"
              >
                <RotateCcw className="h-4 w-4" /> Rematch
              </button>
              <button
                type="button"
                onClick={handleQuit}
                className="min-h-target rounded-md border border-border bg-surface-secondary px-4 text-body font-semibold text-primary"
              >
                Back to Lobby
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

function checkWin(cells: ConnectFourCell[]): { gameOver: boolean; winnerIndex?: number; winningCells?: number[] } {
  const grid: (number | null)[][] = Array.from({ length: ROWS }, () => Array.from({ length: COLS }, () => null));
  const idGrid: number[][] = Array.from({ length: ROWS }, () => Array.from({ length: COLS }, () => 0));

  for (const cell of cells) {
    if (grid[cell.row]) {
      grid[cell.row]![cell.column] = cell.ownerIndex;
      idGrid[cell.row]![cell.column] = cell.id;
    }
  }

  const directions = [[0, 1], [1, 0], [1, 1], [1, -1]] as const;

  for (let r = 0; r < ROWS; r++) {
    for (let c = 0; c < COLS; c++) {
      const owner = grid[r]?.[c];
      if (owner === null || owner === undefined) continue;

      for (const [dr, dc] of directions) {
        const winning: number[] = [idGrid[r]![c]!];
        let valid = true;

        for (let k = 1; k < 4; k++) {
          const nr = r + dr * k;
          const nc = c + dc * k;
          if (nr < 0 || nr >= ROWS || nc < 0 || nc >= COLS || grid[nr]?.[nc] !== owner) {
            valid = false;
            break;
          }
          winning.push(idGrid[nr]![nc]!);
        }

        if (valid) {
          return { gameOver: true, winnerIndex: owner, winningCells: winning };
        }
      }
    }
  }

  const isFull = cells.every((c) => c.ownerIndex !== null);
  return isFull ? { gameOver: true } : { gameOver: false };
}

export default ConnectFour;
