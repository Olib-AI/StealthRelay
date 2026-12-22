import { useChatStore } from '../stores/chat.ts';
import { usePeople, usePoolSummary } from '../hooks/usePool.ts';
import type { Person } from '../view-model/people.ts';
import { previewText } from '../view-model/transcript.ts';
import { UnreadBadge } from '../ui/Badge.tsx';
import { Group, GroupRow } from '../ui/Group.tsx';
import { SidebarHeading, SidebarRow } from '../ui/SplitView.tsx';
import { StateView } from '../ui/StateView.tsx';
import { ChatsIcon, PeopleIcon } from '../ui/icons.tsx';
import Avatar from './Avatar.tsx';

function presence(person: Person): string {
  return person.lastMessage ?? (person.isHost ? 'Host' : person.isHere ? 'Online' : 'Offline');
}

interface ConversationsProps {
  /** The other end of the open private chat, or null for the group's. */
  openPeerId: string | null;
  onOpenGroup: () => void;
  onOpenPerson: (peerId: string) => void;
}

/** Pool Chat's sidebar: the group, then everyone to write to privately. */
export function ConversationSidebar({ openPeerId, onOpenGroup, onOpenPerson }: ConversationsProps) {
  const pool = usePoolSummary();
  const people = usePeople();
  const lastGroupMessage = useChatStore((s) => s.groupMessages.at(-1));
  const unreadGroup = useChatStore((s) => s.unreadGroup);
  return (
    <div className="min-h-0 flex-1 space-y-0.5 overflow-y-auto p-2">
      <SidebarHeading>Current Group</SidebarHeading>
      <SidebarRow
        leading={<span className="flex size-[30px] shrink-0 items-center justify-center rounded-full bg-surface-secondary text-accent"><PeopleIcon aria-hidden className="size-4" /></span>}
        title={pool.name ?? 'Group Chat'}
        detail={lastGroupMessage ? previewText(lastGroupMessage) : 'No messages yet'}
        trailing={<UnreadBadge count={openPeerId === null ? 0 : unreadGroup} />}
        isSelected={openPeerId === null}
        onClick={onOpenGroup}
      />
      <SidebarHeading>People</SidebarHeading>
      {people.length === 0 && <p className="px-2 text-small text-tertiary">Nobody else is here yet.</p>}
      {people.map((person) => (
        <SidebarRow
          key={person.peerId}
          leading={<Avatar emoji={person.avatarEmoji} colorIndex={person.avatarColorIndex} size="sm" isHere={person.isHere} />}
          title={person.name}
          detail={presence(person)}
          trailing={<UnreadBadge count={person.peerId === openPeerId ? 0 : person.unread} />}
          isSelected={person.peerId === openPeerId}
          onClick={() => onOpenPerson(person.peerId)}
        />
      ))}
    </div>
  );
}

/** The same for one window at a time: the Private half of Pool Chat. */
export function PrivateChats({ onOpenPerson }: { onOpenPerson: (peerId: string) => void }) {
  const people = usePeople();
  const recent = people.filter((person) => person.lastMessage !== null);
  const others = people.filter((person) => person.lastMessage === null);

  if (people.length === 0) {
    return (
      <div className="flex min-h-0 flex-1 items-center justify-center p-6">
        <StateView icon={ChatsIcon} title="No Private Chats" text="Start a private conversation with a connected pool member" />
      </div>
    );
  }
  const row = (person: Person) => (
    <GroupRow
      key={person.peerId}
      leading={<Avatar emoji={person.avatarEmoji} colorIndex={person.avatarColorIndex} />}
      title={<span className="truncate">{person.name}</span>}
      detail={<span className="block truncate">{presence(person)}</span>}
      trailing={<UnreadBadge count={person.unread} />}
      hasChevron
      onClick={() => onOpenPerson(person.peerId)}
    />
  );
  return (
    <div className="min-h-0 flex-1 space-y-5 overflow-y-auto overscroll-contain px-(--pane-margin) py-4">
      {recent.length > 0 && <Group title="Recent Chats">{recent.map(row)}</Group>}
      {others.length > 0 && <Group title="Start New Chat">{others.map(row)}</Group>}
    </div>
  );
}
