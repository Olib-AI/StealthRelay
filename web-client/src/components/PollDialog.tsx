import { Plus, X } from 'lucide-react';
import { useId } from 'react';
import { Button, IconButton } from '../ui/Button.tsx';
import { Dialog } from '../ui/Dialog.tsx';
import { SwitchRow } from '../ui/Switch.tsx';
import { cx } from '../ui/cx.ts';
import { FIELD, FIELD_LABEL } from '../ui/field.ts';
import type { PollDraft } from '../view-model/poll.ts';

const MAX_OPTIONS = 6;

interface PollDialogProps {
  draft: PollDraft;
  onChange: (draft: PollDraft) => void;
  onSend: (question: string, options: string[], allowVoteChange: boolean) => void;
  onClose: () => void;
}

function PollDialog({ draft, onChange, onSend, onClose }: PollDialogProps) {
  const questionId = useId();
  const question = draft.question.trim();
  const options = draft.options.map((option) => option.trim()).filter((option) => option.length > 0);
  // Votes are counted by what an option says, so two of the same would be one.
  const hasTwins = new Set(options).size < options.length;
  const canSend = question.length > 0 && options.length >= 2 && !hasTwins;

  return (
    <Dialog
      title="Create Poll"
      onClose={onClose}
      footer={
        <>
          <Button kind="secondary" onClick={onClose}>Cancel</Button>
          <Button type="submit" form={`${questionId}-form`} disabled={!canSend}>Send Poll</Button>
        </>
      }
    >
      <form
        id={`${questionId}-form`}
        className="space-y-5"
        onSubmit={(event) => {
          event.preventDefault();
          if (canSend) onSend(question, options, draft.allowVoteChange);
        }}
      >
        <div>
          <label htmlFor={questionId} className={FIELD_LABEL}>Question</label>
          <input
            id={questionId}
            type="text"
            autoFocus
            autoComplete="off"
            value={draft.question}
            placeholder="Ask a question…"
            onChange={(event) => onChange({ ...draft, question: event.target.value })}
            className={cx(FIELD, 'h-11')}
          />
        </div>
        <fieldset>
          <legend className={FIELD_LABEL}>Options</legend>
          <div className="space-y-2">
            {draft.options.map((option, index) => (
              <div key={index} className="flex items-center gap-1">
                <input
                  type="text"
                  aria-label={`Option ${index + 1}`}
                  autoComplete="off"
                  value={option}
                  placeholder={`Option ${index + 1}`}
                  onChange={(event) => onChange({ ...draft, options: draft.options.with(index, event.target.value) })}
                  className={cx(FIELD, 'h-11')}
                />
                {draft.options.length > 2 && (
                  <IconButton icon={X} label={`Remove option ${index + 1}`} onClick={() => onChange({ ...draft, options: draft.options.toSpliced(index, 1) })} />
                )}
              </div>
            ))}
          </div>
          <div className="flex items-center justify-between gap-3 pt-2">
            <p className={cx('text-small', hasTwins ? 'text-danger' : 'text-secondary')}>
              {hasTwins ? 'Two options say the same.' : `Add 2 to ${MAX_OPTIONS} options for voters to choose from.`}
            </p>
            {draft.options.length < MAX_OPTIONS && (
              <Button kind="secondary" size="compact" icon={Plus} onClick={() => onChange({ ...draft, options: [...draft.options, ''] })}>Add Option</Button>
            )}
          </div>
        </fieldset>
        <SwitchRow
          title="Allow changing vote"
          detail={draft.allowVoteChange ? 'Voters can change their choice at any time.' : 'A vote is final.'}
          isOn={draft.allowVoteChange}
          onChange={(allowVoteChange) => onChange({ ...draft, allowVoteChange })}
        />
      </form>
    </Dialog>
  );
}

export default PollDialog;
