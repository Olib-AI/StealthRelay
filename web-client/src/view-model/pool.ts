import type { ConnectionStatus } from '../stores/connection.ts';
import type { PoolInfo } from '../stores/pool.ts';
import type { OuterLayerStatus } from '../transport/pool-transport-security.ts';

export function relayName(serverUrl: string | null): string {
  return (serverUrl ?? '').replace(/^wss?:\/\//, '').replace(/\/$/, '');
}

/**
 * The pool's name, if anyone told this page. The relay is never told one: what it sends is made up from
 * the pool's ID, and so is what stands in for a missing one. Neither is a name.
 */
export function poolName(pool: PoolInfo | null): string | null {
  if (!pool || pool.name === 'Pool' || pool.name.toLowerCase() === `pool-${pool.poolId}`.toLowerCase()) return null;
  return pool.name;
}

export interface Protection {
  label: string;
  detail: string;
  tone: 'success' | 'warning' | 'danger';
}

/** In a word or two. SecurityBanner has the whole story whenever this is not `success`. */
export function protectionOf(security: OuterLayerStatus | null): Protection {
  switch (security?.kind) {
    case 'protected':
    case 'downgradeRefused':
      return { label: 'Encrypted', detail: "Messages are end-to-end encrypted. The relay passes them on and can't read them.", tone: 'success' };
    case 'hostNotProtected':
    case 'hostIdentityMismatch':
      return { label: 'Not protected', detail: 'Nothing is being sent or received.', tone: 'danger' };
    default:
      return { label: 'Securing', detail: 'Nothing is sent until the host has secured this pool.', tone: 'warning' };
  }
}

/** Why nothing leaves this page right now, or null while it does. What is written meanwhile waits. */
export function sendHold(status: ConnectionStatus, security: OuterLayerStatus | null): 'relay' | 'protection' | null {
  if (status === 'reconnecting') return 'relay';
  if (status !== 'connected') return null;
  return security?.kind === 'protected' || security?.kind === 'downgradeRefused' ? null : 'protection';
}
