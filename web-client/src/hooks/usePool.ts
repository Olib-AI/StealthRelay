import { useMemo } from 'react';
import { useChatStore } from '../stores/chat.ts';
import { useConnectionStore } from '../stores/connection.ts';
import { usePoolStore } from '../stores/pool.ts';
import { shownName } from '../protocol/peer-names.ts';
import { listPeople, type Person } from '../view-model/people.ts';
import { poolName, relayName } from '../view-model/pool.ts';
import type { ConnectionStatus } from '../stores/connection.ts';
import type { Tone } from '../ui/Badge.tsx';

/** The other people of this pool, as every list shows them. */
export function usePeople(): Person[] {
  const peers = usePoolStore((s) => s.peers);
  const hostPeerId = usePoolStore((s) => s.poolInfo?.hostPeerId ?? null);
  const localName = usePoolStore((s) => s.userProfile.displayName);
  const localPeerId = useConnectionStore((s) => s.localPeerId);
  const privateMessages = useChatStore((s) => s.privateMessages);
  const unreadPrivate = useChatStore((s) => s.unreadPrivate);
  return useMemo(
    () => listPeople({ peers, localPeerId, localName, hostPeerId, privateMessages, unreadPrivate }),
    [peers, localPeerId, localName, hostPeerId, privateMessages, unreadPrivate],
  );
}

/** The connection in the app's words. */
const STATES: Record<ConnectionStatus, { label: string; tone: Tone }> = {
  idle: { label: 'Not Connected', tone: 'neutral' },
  disconnected: { label: 'Not Connected', tone: 'neutral' },
  failed: { label: 'Not Connected', tone: 'neutral' },
  connecting: { label: 'Connecting…', tone: 'warning' },
  waiting_approval: { label: 'Waiting for Host', tone: 'warning' },
  connected: { label: 'Connected', tone: 'success' },
  reconnecting: { label: 'Reconnecting…', tone: 'warning' },
};

const HOST_OFFLINE = { label: 'Host offline', tone: 'warning' } as const;

export function usePoolSummary() {
  const poolInfo = usePoolStore((s) => s.poolInfo);
  const peers = usePoolStore((s) => s.peers);
  const serverUrl = useConnectionStore((s) => s.serverUrl);
  const localPeerId = useConnectionStore((s) => s.localPeerId);
  const status = useConnectionStore((s) => s.status);
  const host = peers.find((peer) => peer.peerId === poolInfo?.hostPeerId);
  const name = poolName(poolInfo);
  const hostOffline = useConnectionStore((s) => s.hostOffline);
  // The app counts everyone, oneself included, wherever it shows a number.
  const online = peers.filter((peer) => peer.peerId !== localPeerId).length + 1;
  const { label, tone } = status === 'connected' && hostOffline ? HOST_OFFLINE : STATES[status];
  const maxPeers = poolInfo?.maxPeers ?? 0;
  const isReconnecting = status === 'reconnecting';
  return {
    /** Null: nobody told this page. */
    name,
    relay: relayName(serverUrl),
    host: host ? shownName(host) : null,
    /** Everyone here, and how many may be. */
    count: maxPeers > 0 ? `${online}/${maxPeers}` : `${online}`,
    label,
    tone,
    /** For the menu bar: the name where there is one, the state where there is none. */
    capsule: name !== null && tone === 'success' ? name : label,
    presence: isReconnecting ? label : `${online} online`,
    isReconnecting,
  };
}
