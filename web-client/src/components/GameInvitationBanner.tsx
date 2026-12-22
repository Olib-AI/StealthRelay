import { useEffect, useCallback } from 'react';
import { Gamepad2, X, Eye } from 'lucide-react';
import { useGameStore } from '../stores/game.ts';
import { useConnectionStore } from '../stores/connection.ts';
import { usePoolStore } from '../stores/pool.ts';
import { transport } from '../transport/websocket.ts';
import type { GameInvitationResponse, GameControlPayload } from '../protocol/messages.ts';
import { base64Encode } from '../utils/base64.ts';

const textEncoder = new TextEncoder();

const GAME_NAMES: Record<string, string> = {
  connect_four: 'Connect Four',
  chain_reaction: 'Chain Reaction',
  chess: 'Chess',
  ludo: 'Ludo',
};

const AUTO_DISMISS_MS = 30000;

interface GameInvitationBannerProps {
  onNavigateToGames: () => void;
}

function GameInvitationBanner({ onNavigateToGames }: GameInvitationBannerProps) {
  const pendingInvitation = useGameStore((s) => s.pendingInvitation);
  const peers = usePoolStore((s) => s.peers);

  const handleDecline = useCallback(() => {
    const invitation = useGameStore.getState().pendingInvitation;
    const peerId = useConnectionStore.getState().localPeerId;
    if (!invitation || !peerId) {
      useGameStore.getState().clearInvitation();
      return;
    }

    const profile = usePoolStore.getState().userProfile;
    const response: GameInvitationResponse = {
      invitationID: invitation.invitationID,
      accepted: false,
      responderPeerID: peerId,
      responderName: profile.displayName,
    };

    const respData = base64Encode(textEncoder.encode(JSON.stringify(response)));
    const controlPayload: GameControlPayload = {
      controlType: 'invite_response',
      gameType: invitation.gameType as GameControlPayload['gameType'],
      sessionID: invitation.sessionID,
      data: respData,
    };

    transport.sendGameControl(controlPayload, [invitation.hostPeerID]);
    useGameStore.getState().clearInvitation();
  }, []);

  useEffect(() => {
    if (!pendingInvitation) return;
    const timer = setTimeout(() => {
      handleDecline();
    }, AUTO_DISMISS_MS);
    return () => clearTimeout(timer);
  }, [handleDecline, pendingInvitation]);

  const handleView = useCallback(() => {
    onNavigateToGames();
  }, [onNavigateToGames]);

  if (!pendingInvitation) return null;

  const hostPeer = peers.find((p) => p.peerId === pendingInvitation.hostPeerID);
  const gameName = GAME_NAMES[pendingInvitation.gameType] ?? pendingInvitation.gameType.replace(/_/g, ' ');

  return (
    <div className="absolute top-2 right-3 left-3 z-[60] md:left-auto md:w-[340px] pointer-events-none animate-appear">
      <div
        className="pointer-events-auto w-full rounded-md border border-border bg-surface-elevated p-3 shadow-floating"
      >
        <div className="flex items-center gap-3">
          <div className="h-10 w-10 rounded-md flex items-center justify-center shrink-0 tint-accent">
            <Gamepad2 className="h-5 w-5 text-accent" />
          </div>
          <div className="flex-1 min-w-0">
            <p className="text-small font-semibold">Game Invitation</p>
            <p className="text-caption text-secondary truncate">
              {hostPeer?.displayName ?? pendingInvitation.hostName} wants to play {gameName}
            </p>
          </div>
        </div>
        <div className="flex gap-2 mt-2.5">
          <button
            type="button"
            onClick={handleDecline}
            className="flex-1 flex items-center justify-center gap-1.5 min-h-target rounded-md border border-border bg-surface-secondary text-body font-semibold"
          >
            <X className="h-3.5 w-3.5" /> Decline
          </button>
          <button
            type="button"
            onClick={handleView}
            className="flex-1 flex items-center justify-center gap-1.5 min-h-target rounded-md bg-accent text-body font-semibold text-on-accent"
          >
            <Eye className="h-3.5 w-3.5" /> View
          </button>
        </div>
      </div>
    </div>
  );
}

export default GameInvitationBanner;
