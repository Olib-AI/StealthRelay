import { useCallback, useRef, useState, type ReactNode } from 'react';
import { useConnectionStore } from '../stores/connection.ts';
import { usePoolStore } from '../stores/pool.ts';
import { parseInvitationUrl, isInvitationExpired } from '../crypto/invitation.ts';
import { decodeCard, decodeCardQRText } from '../crypto/sealed-card.ts';
import { transport } from '../transport/websocket.ts';
import { usePoolSummary } from '../hooks/usePool.ts';
import { useWindow } from '../desktop/window-context.ts';
import { StatusDot } from '../ui/Badge.tsx';
import { Button } from '../ui/Button.tsx';
import { Notice } from '../ui/Notice.tsx';
import { SidebarHeading, SidebarRow, SplitView } from '../ui/SplitView.tsx';
import { StateView } from '../ui/StateView.tsx';
import { CardIcon, CheckIcon, LinkIcon, LockIcon, PoolIcon, QrIcon } from '../ui/icons.tsx';
import { cx } from '../ui/cx.ts';
import { FIELD, FIELD_LABEL } from '../ui/field.ts';
import ProfileRow from '../components/ProfileRow.tsx';
import QRScanner from '../components/QRScanner.tsx';

const BAD_CARD_TEXT = "This invite card is damaged, or isn't a StealthOS card. Ask the host for a new one.";

/** What this page protects, and what it can't. */
function PrivacyNote() {
  return (
    <p className="flex gap-2 text-caption text-tertiary">
      <LockIcon aria-hidden className="mt-px size-3.5 shrink-0" />
      <span>Messages are encrypted on this page before they're sent, so the relay can't read them. This page comes from whoever hosts it, so use a copy you trust. No account required.</span>
    </p>
  );
}

/** From the request to the host's answer. */
function Joining() {
  const pool = usePoolSummary();
  const status = useConnectionStore((s) => s.status);
  const powProgress = useConnectionStore((s) => s.powProgress);
  const keyHint = useConnectionStore((s) => s.keyHint);
  const isWaiting = status === 'waiting_approval';

  return (
    <div className="space-y-5">
      <StateView
        role="status"
        icon={PoolIcon}
        title={isWaiting ? 'Waiting for the host to let you in' : 'Connecting to the relay'}
        text={isWaiting ? 'The host has your request. This page opens the pool as soon as they accept it.' : pool.relay}
      />
      <div className="mx-auto h-1 w-40 overflow-hidden rounded-full bg-surface-secondary">
        <div className="animate-working h-full w-1/3 rounded-full bg-accent" />
      </div>
      {powProgress !== null && (
        <p className="text-center text-small text-secondary">
          Solving proof-of-work challenge…
          <span className="block text-caption text-tertiary tabular-nums">{powProgress.toLocaleString()} hashes tried</span>
        </p>
      )}
      {isWaiting && keyHint && (
        <div className="rounded-md border border-border bg-surface p-4">
          <p className="text-caption text-secondary">Your key starts with</p>
          <p className="font-mono text-title font-semibold tracking-[0.08em] select-text">{keyHint}</p>
          <p className="pt-1 text-caption text-secondary">The host sees this too, and may ask you for it.</p>
        </div>
      )}
      {isWaiting && <div className="flex justify-center"><Button kind="secondary" onClick={() => transport.disconnect()}>Cancel</Button></div>}
    </div>
  );
}

/** Connection Pool before there is one: the way in is an invitation. */
function JoinView({ onEditProfile }: { onEditProfile: () => void }) {
  const [inviteUrl, setInviteUrl] = useState('');
  const [parseError, setParseError] = useState<string | null>(null);
  const [isValid, setIsValid] = useState(false);
  const [showScanner, setShowScanner] = useState(false);
  const [cardError, setCardError] = useState<string | null>(null);
  const [isDropTarget, setIsDropTarget] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const linkRef = useRef<HTMLInputElement | null>(null);
  const latestUrl = useRef('');
  const status = useConnectionStore((s) => s.status);
  const error = useConnectionStore((s) => s.error);
  const userProfile = usePoolStore((s) => s.userProfile);
  const pool = usePoolSummary();
  const { isWide } = useWindow();

  const validateUrl = useCallback((url: string) => {
    latestUrl.current = url;
    setInviteUrl(url);
    setParseError(null);
    setCardError(null);
    setIsValid(false);

    if (url.trim().length === 0) return;

    try {
      const parsed = parseInvitationUrl(url);
      if (isInvitationExpired(parsed)) {
        setParseError('This invitation has expired. Ask the host for a new one.');
        // Someone the host already let in doesn't need the link to be current: the relay decides.
        void transport.mayRejoinWith(parsed).then((mayRejoin) => {
          if (mayRejoin && latestUrl.current === url) {
            setParseError(null);
            setIsValid(true);
          }
        });
        return;
      }
      setIsValid(true);
    } catch (err) {
      setParseError(err instanceof Error ? err.message : 'This invitation could not be read.');
    }
  }, []);

  const canJoin = isValid && userProfile.displayName.trim().length > 0;

  function handleJoin() {
    if (!canJoin) return;
    void transport.connect(inviteUrl);
    // The link holds the pool's invite key. It has done its job, so it doesn't stay on screen.
    setInviteUrl('');
    setIsValid(false);
  }

  function handleQRScan(result: string) {
    setShowScanner(false);
    // New invite-card QRs encode `stcard1:<base64>` text. Detect that
    // first, unwrap to .stcard bytes, then to the inner stealth://invite/
    // URL. Plain stealth://invite/ QRs continue to work via validateUrl.
    const cardBytes = decodeCardQRText(result);
    if (cardBytes) {
      try {
        const url = decodeCard(cardBytes);
        validateUrl(url);
      } catch {
        setCardError(BAD_CARD_TEXT);
      }
      return;
    }
    validateUrl(result);
  }

  const handleCardFile = useCallback(async (file: File) => {
    setCardError(null);
    try {
      const buf = new Uint8Array(await file.arrayBuffer());
      const url = decodeCard(buf);
      validateUrl(url);
    } catch {
      setCardError(BAD_CARD_TEXT);
    }
  }, [validateUrl]);

  async function handlePaste() {
    try {
      const text = await navigator.clipboard.readText();
      validateUrl(text);
    } catch {
      setParseError("This page isn't allowed to read the clipboard. Paste the link into the field instead.");
    }
  }

  const isJoining = status === 'connecting' || status === 'waiting_approval';
  const problem = parseError ?? cardError ?? (status === 'failed' ? error : null);
  const scan = () => setShowScanner(true);
  const chooseCard = () => fileInputRef.current?.click();

  const invitation = (
    <div className="space-y-5">
      <StateView
        icon={PoolIcon}
        title="Join via Invitation"
        text={isWide ? 'Open the invite card your friend sent you, drop it here, or paste their invitation link.' : 'Open the invite card your friend sent you, or paste their invitation link.'}
      />
      <div>
        <label htmlFor="invitation" className={FIELD_LABEL}>Invitation Link</label>
        <div className="relative">
          <LinkIcon aria-hidden className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-secondary" />
          <input
            ref={linkRef}
            id="invitation"
            type="text"
            value={inviteUrl}
            onChange={(e) => validateUrl(e.target.value)}
            onKeyDown={(e) => { if (e.key === 'Enter') handleJoin(); }}
            placeholder="Paste the link here"
            autoComplete="off"
            autoCorrect="off"
            autoCapitalize="off"
            spellCheck={false}
            aria-invalid={parseError !== null}
            className={cx(FIELD, 'h-11 pr-[72px] pl-9')}
          />
          <button
            type="button"
            onClick={() => void handlePaste()}
            className="absolute top-0.5 right-0.5 bottom-0.5 rounded-md px-3.5 text-small font-semibold text-accent hover:bg-surface"
          >
            Paste
          </button>
        </div>
        <div aria-live="polite" className="empty:hidden mt-2">
          {problem ? <Notice role="alert">{problem}</Notice> : isValid ? (
            <p className="flex items-center gap-1.5 text-small text-success"><CheckIcon aria-hidden className="size-4" />This invitation can be used.</p>
          ) : null}
        </div>
      </div>
      <div className="grid grid-cols-2 justify-center gap-2 lg:flex lg:flex-wrap">
        <Button size="compact" icon={PoolIcon} onClick={handleJoin} disabled={!canJoin} className="max-lg:col-span-2">Join Pool</Button>
        <Button size="compact" kind="secondary" icon={QrIcon} onClick={scan} className="max-lg:text-small!">Scan QR Code</Button>
        <Button size="compact" kind="secondary" icon={CardIcon} onClick={chooseCard} className="max-lg:text-small!">Open Invite Card</Button>
      </div>
    </div>
  );

  const content: ReactNode = (
    <div
      className="flex min-h-0 flex-1 flex-col overflow-y-auto overscroll-contain"
      onDragOver={(e) => {
        e.preventDefault();
        if (!isJoining && e.dataTransfer.types.includes('Files')) setIsDropTarget(true);
      }}
      onDragLeave={(e) => { if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setIsDropTarget(false); }}
      onDrop={(e) => {
        e.preventDefault();
        setIsDropTarget(false);
        const file = e.dataTransfer.files[0];
        if (file && !isJoining) void handleCardFile(file);
      }}
    >
      <div className={cx('mx-auto flex w-full max-w-[540px] flex-1 flex-col gap-6 px-(--pane-margin) py-5', isDropTarget && 'rounded-md outline-2 -outline-offset-8 outline-accent outline-dashed')}>
        {!isWide && <div className="flex justify-end"><ProfileRow isCapsule onClick={onEditProfile} /></div>}
        <div className="my-auto">{isJoining ? <Joining /> : invitation}</div>
        <PrivacyNote />
      </div>
    </div>
  );

  return (
    <>
      {isWide ? (
        <SplitView
          label="Pools and people"
          leading={<span className="flex min-w-0 items-center gap-1.5 text-small text-secondary"><StatusDot tone={pool.tone} /><span className="truncate">{pool.label}</span></span>}
          sidebar={(onChosen) => (
            <>
              <div className="min-h-0 flex-1 space-y-0.5 overflow-y-auto p-2">
                <SidebarHeading>Remote Pool</SidebarHeading>
                <SidebarRow leading={<LinkIcon aria-hidden className="size-4 shrink-0" />} title="Join via Invitation" isSelected onClick={() => { onChosen(); linkRef.current?.focus(); }} />
                {!isJoining && <SidebarRow leading={<QrIcon aria-hidden className="size-4 shrink-0" />} title="Scan QR Code" onClick={() => { onChosen(); scan(); }} />}
                {!isJoining && <SidebarRow leading={<CardIcon aria-hidden className="size-4 shrink-0" />} title="Open Invite Card" onClick={() => { onChosen(); chooseCard(); }} />}
              </div>
              <ProfileRow onClick={() => { onChosen(); onEditProfile(); }} />
            </>
          )}
        >
          {content}
        </SplitView>
      ) : content}
      <input
        ref={fileInputRef}
        type="file"
        accept=".stcard,application/vnd.stealthos.card"
        className="hidden"
        onChange={(e) => {
          const file = e.target.files?.[0];
          if (file) void handleCardFile(file);
          e.target.value = '';
        }}
      />
      {showScanner && <QRScanner onScan={handleQRScan} onClose={() => setShowScanner(false)} />}
    </>
  );
}

export default JoinView;
