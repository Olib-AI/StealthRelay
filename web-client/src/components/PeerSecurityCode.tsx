import { useChatStore } from '../stores/chat.ts';
import { Dialog } from '../ui/Dialog.tsx';
import { cx } from '../ui/cx.ts';
import { LockIcon } from '../ui/icons.tsx';

function Row({ title, value, isLarge }: { title: string; value: string; isLarge?: boolean }) {
  return (
    <div className="space-y-1">
      <dt className="text-small text-secondary">{title}</dt>
      <dd className={cx('font-mono break-words select-text', isLarge ? 'text-heading font-semibold' : 'text-small')}>{value}</dd>
    </div>
  );
}

/** PeerSecurityCodeView in the app. The codes come out the same on both sides unless someone swapped keys. */
function SecurityCode({ peerId, name }: { peerId: string; name: string }) {
  const info = useChatStore((s) => s.peerSecurity[peerId]);
  if (!info) return <p className="text-small text-secondary">No secure session with {name} yet.</p>;
  return (
    <div className="space-y-5">
      <p className="text-small text-secondary">
        Compare this code with {name} in person or on a call. If it matches on both devices, nobody is intercepting your messages.
      </p>
      <dl className="space-y-5">
        <Row title="Safety code" value={info.safetyCode} isLarge />
        <Row title={`${name}'s key`} value={info.theirKey} />
        <Row title="Your key" value={info.yourKey} />
      </dl>
    </div>
  );
}

/** A lock on its own does not say what it does, and a touch screen shows no tooltip. */
export function SecurityCodeButton({ name, onClick }: { name: string; onClick: () => void }) {
  return (
    <button
      type="button"
      aria-label={`Security code with ${name}`}
      title={`Security code with ${name}`}
      onClick={onClick}
      className="flex min-h-target shrink-0 items-center gap-1.5 rounded-md px-2 text-caption font-medium text-secondary hover:bg-surface-secondary hover:text-primary lg:px-2.5"
    >
      <LockIcon aria-hidden className="size-3.5 text-success" />
      Security code
    </button>
  );
}

export function SecurityCodeDialog({ peerId, name, onClose }: { peerId: string; name: string; onClose: () => void }) {
  return (
    <Dialog title="Security code" onClose={onClose} closesOnOutsideClick>
      <SecurityCode peerId={peerId} name={name} />
    </Dialog>
  );
}
