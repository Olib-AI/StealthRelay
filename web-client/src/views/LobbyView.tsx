import { useState } from 'react';
import { useChatStore } from '../stores/chat.ts';
import { useConnectionStore } from '../stores/connection.ts';
import { usePoolStore } from '../stores/pool.ts';
import { CALLS_ENABLED, GAMES_ENABLED } from '../protocol/features.ts';
import { usePeople, usePoolSummary } from '../hooks/usePool.ts';
import { useWindow } from '../desktop/window-context.ts';
import { protectionOf } from '../view-model/pool.ts';
import type { Person } from '../view-model/people.ts';
import { Badge, StatusDot, UnreadBadge } from '../ui/Badge.tsx';
import { Button, TextButton } from '../ui/Button.tsx';
import { Group, GroupRow, IconTile } from '../ui/Group.tsx';
import { SidebarHeading, SidebarRow, SplitView } from '../ui/SplitView.tsx';
import { Fact } from '../ui/StateView.tsx';
import { ChatsIcon, GameIcon, KeyIcon, LockIcon, PoolIcon, ServerIcon, ShieldAlertIcon, ShieldIcon } from '../ui/icons.tsx';
import Avatar from '../components/Avatar.tsx';
import { SecurityCodeButton, SecurityCodeDialog } from '../components/PeerSecurityCode.tsx';
import ProfileRow from '../components/ProfileRow.tsx';

interface LobbyViewProps {
  onOpenGroup: () => void;
  onOpenPerson: (peerId: string) => void;
  gamesLabel: string;
  onGames: () => void;
  onEditProfile: () => void;
  onLeave: () => void;
}

/** Connection Pool while in one: who is here, and what the pool runs on. */
function LobbyView({ onOpenGroup, onOpenPerson, gamesLabel, onGames, onEditProfile, onLeave }: LobbyViewProps) {
  const pool = usePoolSummary();
  const people = usePeople();
  const { isWide } = useWindow();
  const profile = usePoolStore((s) => s.userProfile);
  const hostPeerId = usePoolStore((s) => s.poolInfo?.hostPeerId);
  const localPeerId = useConnectionStore((s) => s.localPeerId);
  const security = useConnectionStore((s) => s.security);
  const hostOffline = useConnectionStore((s) => s.hostOffline);
  const peerSecurity = useChatStore((s) => s.peerSecurity);
  const [codeFor, setCodeFor] = useState<Person | null>(null);
  const here = people.filter((person) => person.isHere);
  const away = people.filter((person) => !person.isHere);
  const protection = protectionOf(security);
  const title = pool.name ?? 'This Pool';

  const state = (
    <span className="flex min-w-0 items-center gap-1.5 text-small text-secondary">
      <StatusDot tone={pool.tone} />
      <span className="truncate">{pool.label}</span>
    </span>
  );
  const leave = <TextButton onClick={onLeave}>Leave Pool</TextButton>;

  const content = (
    <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain">
      <div className="mx-auto flex min-h-full max-w-[688px] flex-col gap-5 px-(--pane-margin) py-4">
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="min-w-0 truncate text-heading font-semibold">{title}</h3>
            <Badge tone={protection.tone} icon={protection.tone === 'success' ? LockIcon : ShieldAlertIcon}>{protection.label}</Badge>
            <Badge>Relay</Badge>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button size="compact" icon={ChatsIcon} onClick={onOpenGroup}>Open Pool Chat</Button>
            {GAMES_ENABLED && <Button size="compact" kind="secondary" icon={GameIcon} onClick={onGames}>{gamesLabel}</Button>}
          </div>
        </div>

        <Group title="Participants" trailing={pool.count} footer={here.length === 0 ? 'Nobody else is here yet. Everyone the host lets in appears here.' : undefined}>
          <GroupRow
            leading={<Avatar emoji={profile.avatarEmoji} colorIndex={profile.avatarColorIndex} size="sm" />}
            title={
              <>
                <span className="truncate">{profile.displayName}</span>
                {localPeerId !== null && localPeerId === hostPeerId && <Badge tone="warning">Host</Badge>}
                <Badge tone="accent">You</Badge>
              </>
            }
            detail={<span className={pool.isReconnecting ? 'text-warning' : 'text-success'}>{pool.isReconnecting ? pool.label : 'Connected'}</span>}
            actions={<TextButton onClick={onEditProfile}>Edit Profile</TextButton>}
          />
          {here.map((person) => (
            <GroupRow
              key={person.peerId}
              label={`Message ${person.name}`}
              leading={<Avatar emoji={person.avatarEmoji} colorIndex={person.avatarColorIndex} size="sm" />}
              title={<><span className="truncate">{person.name}</span>{person.isHost && <Badge tone="warning">Host</Badge>}</>}
              detail={<span className={person.isHost && hostOffline ? 'text-warning' : 'text-success'}>{person.isHost && hostOffline ? 'Offline' : 'Connected'}</span>}
              trailing={<UnreadBadge count={person.unread} />}
              onClick={() => onOpenPerson(person.peerId)}
              actions={peerSecurity[person.peerId] && <SecurityCodeButton name={person.name} onClick={() => setCodeFor(person)} />}
            />
          ))}
        </Group>

        {away.length > 0 && (
          <Group title="Left the pool">
            {away.map((person) => (
              <GroupRow
                key={person.peerId}
                label={`Open the chat with ${person.name}`}
                leading={<Avatar emoji={person.avatarEmoji} colorIndex={person.avatarColorIndex} size="sm" />}
                title={<span className="truncate">{person.name}</span>}
                detail="Offline"
                trailing={<UnreadBadge count={person.unread} />}
                hasChevron
                onClick={() => onOpenPerson(person.peerId)}
              />
            ))}
          </Group>
        )}

        <Group
          title="Remote Pool"
          footer={CALLS_ENABLED || GAMES_ENABLED ? undefined : "Calls and games aren't available on the web yet. Use the StealthOS app for them."}
        >
          <GroupRow leading={<IconTile icon={ServerIcon} />} title="Relay" detail={<span className="break-all select-text">{pool.relay}</span>} />
          <GroupRow
            leading={<IconTile icon={protection.tone === 'success' ? ShieldIcon : ShieldAlertIcon} tone={protection.tone === 'success' ? 'success' : 'warning'} />}
            title={protection.label}
            detail={protection.detail}
          />
          {localPeerId && <GroupRow leading={<IconTile icon={KeyIcon} tone="neutral" />} title="Your key starts with" trailing={<span className="font-mono text-small text-secondary select-text">{localPeerId.slice(0, 8)}</span>} />}
        </Group>

        {protection.tone === 'success' && <p className="mt-auto pt-1 text-center"><Fact icon={ShieldIcon}>End-to-end encrypted</Fact></p>}
      </div>
      {codeFor && <SecurityCodeDialog peerId={codeFor.peerId} name={codeFor.name} onClose={() => setCodeFor(null)} />}
    </div>
  );

  if (!isWide) {
    return (
      <>
        <div className="flex h-header shrink-0 items-center justify-between gap-2 border-b border-separator bg-surface pr-1 pl-(--pane-margin)">
          {state}
          {leave}
        </div>
        {content}
      </>
    );
  }
  return (
    <SplitView
      label="Pools and people"
      leading={state}
      trailing={leave}
      sidebar={(onChosen) => (
        <>
          <div className="min-h-0 flex-1 space-y-0.5 overflow-y-auto p-2">
            <SidebarHeading>This Pool</SidebarHeading>
            <SidebarRow leading={<PoolIcon aria-hidden className="size-4 shrink-0 text-accent" />} title={title} isSelected trailing={<span className="text-small text-secondary tabular-nums">{pool.count}</span>} onClick={onChosen} />
            <SidebarHeading>Participants</SidebarHeading>
            <SidebarRow leading={<Avatar emoji={profile.avatarEmoji} colorIndex={profile.avatarColorIndex} size="sm" isHere />} title={profile.displayName} detail="You" onClick={() => { onChosen(); onEditProfile(); }} />
            {people.map((person) => (
              <SidebarRow
                key={person.peerId}
                leading={<Avatar emoji={person.avatarEmoji} colorIndex={person.avatarColorIndex} size="sm" isHere={person.isHere} />}
                title={person.name}
                detail={person.isHost ? 'Host' : person.isHere ? 'Connected' : 'Offline'}
                trailing={<UnreadBadge count={person.unread} />}
                onClick={() => { onChosen(); onOpenPerson(person.peerId); }}
              />
            ))}
          </div>
          <ProfileRow onClick={() => { onChosen(); onEditProfile(); }} />
        </>
      )}
    >
      {content}
    </SplitView>
  );
}

export default LobbyView;
