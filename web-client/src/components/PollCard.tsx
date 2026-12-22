import type { ChatMessage } from '../stores/chat.ts';
import { cx } from '../ui/cx.ts';
import { CheckIcon, LockIcon, PollIcon } from '../ui/icons.tsx';

interface PollCardProps {
  poll: NonNullable<ChatMessage['pollData']>;
  localPeerId: string | null;
  onVote: (option: string) => void;
}

function PollCard({ poll, localPeerId, onVote }: PollCardProps) {
  const total = Object.values(poll.votes).reduce((sum, voters) => sum + voters.length, 0);
  const isMine = (option: string) => localPeerId !== null && (poll.votes[option] ?? []).includes(localPeerId);
  const isLocked = !poll.allowVoteChange && poll.options.some(isMine);

  return (
    <div className="w-[280px] max-w-full rounded-lg border border-border bg-surface p-3 text-primary lg:w-[340px] lg:rounded-md">
      <p className="flex items-center gap-1.5 text-caption">
        <PollIcon aria-hidden className="size-3.5 shrink-0 text-accent" />
        <span className="flex-1 font-semibold text-accent">Poll</span>
        {isLocked && <LockIcon aria-hidden className="size-3 text-secondary" />}
        <span className="text-secondary tabular-nums">{isLocked && 'Vote locked, '}{total === 1 ? '1 vote' : `${total} votes`}</span>
      </p>
      <p className="pt-1.5 pb-2 text-body font-semibold break-words">{poll.question}</p>
      <div className="space-y-1.5">
        {poll.options.map((option) => {
          const votes = poll.votes[option]?.length ?? 0;
          const share = total > 0 ? (votes / total) * 100 : 0;
          const isChosen = isMine(option);
          return (
            <button
              key={option}
              type="button"
              aria-pressed={isChosen}
              aria-label={`${option}, ${votes === 1 ? '1 vote' : `${votes} votes`}`}
              disabled={isLocked}
              onClick={() => onVote(option)}
              className={cx('relative flex min-h-[max(var(--target),36px)] w-full items-center gap-2 overflow-hidden rounded-sm border px-2.5 py-1.5 text-left', isChosen ? 'border-accent' : 'border-border enabled:hover:border-border-strong')}
            >
              <span aria-hidden className="tint-accent absolute inset-y-0 left-0 transition-[width] duration-200" style={{ width: `${share}%` }} />
              <span className="relative min-w-0 flex-1 text-body break-words">{option}</span>
              {isChosen && <CheckIcon aria-hidden className="relative size-4 shrink-0 text-accent" />}
              <span className="relative shrink-0 text-small font-semibold text-accent tabular-nums">{votes}</span>
            </button>
          );
        })}
      </div>
    </div>
  );
}

export default PollCard;
