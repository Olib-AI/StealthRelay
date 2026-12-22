import { create } from 'zustand';
import { useChatStore, type ChatMessage } from '../stores/chat.ts';
import { useConnectionStore } from '../stores/connection.ts';
import { MAX_AGE_MS } from '../transport/outer-frame.ts';
import { sendHold } from './pool.ts';

/**
 * Whether a message of one's own went out. The transport keeps no state per message, so this is worked
 * out from what is known: when sending was held back, that everyone refuses a frame sealed more than
 * `MAX_AGE_MS` ago, and that a private message waits for the other's key and is dropped if they leave.
 */
export interface Hold {
  from: number;
  /** Null while it lasts. */
  to: number | null;
  /** What is written is sealed at once and grows old. Otherwise it is sealed when it goes. */
  sealsAtOnce: boolean;
}

/** The other end of a private chat. */
export interface Recipient {
  isHere: boolean;
  hasKey: boolean;
  /** When there last was a key for them on this page. */
  lastKeyAt: number;
}

export type Delivery = 'waiting' | 'failed' | null;

export function deliveryOf(message: Pick<ChatMessage, 'timestamp' | 'isEncrypted'>, holds: readonly Hold[], recipient: Recipient | null): Delivery {
  const hold = holds.find(({ from, to }) => message.timestamp >= from && (to === null || message.timestamp <= to));
  if (hold?.to === null) return 'waiting';
  if (hold?.sealsAtOnce && hold.to !== null && hold.to - message.timestamp > MAX_AGE_MS) return 'failed';
  if (!recipient || message.isEncrypted || recipient.hasKey || recipient.lastKeyAt >= message.timestamp) return null;
  return recipient.isHere ? 'waiting' : 'failed';
}

interface DeliveryState {
  holds: Hold[];
  lastKeyAt: Record<string, number>;
}

const NOTHING: DeliveryState = { holds: [], lastKeyAt: {} };

export const useDeliveryStore = create<DeliveryState>(() => NOTHING);

/** Notes when sending is held back and when keys come and go, for as long as the page is open. */
export function watchDelivery(): () => void {
  function noteConnection() {
    const { status, security } = useConnectionStore.getState();
    const { holds } = useDeliveryStore.getState();
    if (status !== 'connected' && status !== 'reconnecting') {
      if (useDeliveryStore.getState() !== NOTHING) useDeliveryStore.setState(NOTHING);
      return;
    }
    const reason = sendHold(status, security);
    const last = holds.at(-1);
    const isHeld = last?.to === null;
    if (reason && !isHeld) {
      const sealsAtOnce = reason === 'relay' && sendHold('connected', security) === null;
      useDeliveryStore.setState({ holds: [...holds, { from: Date.now(), to: null, sealsAtOnce }] });
    } else if (!reason && isHeld) {
      useDeliveryStore.setState({ holds: [...holds.slice(0, -1), { ...last, to: Date.now() }] });
    }
  }
  noteConnection();
  const stops = [
    useConnectionStore.subscribe(noteConnection),
    useChatStore.subscribe((state, before) => {
      if (state.peerSymmetricKeys === before.peerSymmetricKeys) return;
      const changed = Object.keys({ ...before.peerSymmetricKeys, ...state.peerSymmetricKeys })
        .filter((peerId) => state.peerSymmetricKeys[peerId] !== before.peerSymmetricKeys[peerId]);
      if (changed.length === 0) return;
      const now = Date.now();
      useDeliveryStore.setState(({ lastKeyAt }) => ({ lastKeyAt: { ...lastKeyAt, ...Object.fromEntries(changed.map((peerId) => [peerId, now])) } }));
    }),
  ];
  return () => stops.forEach((stop) => stop());
}
