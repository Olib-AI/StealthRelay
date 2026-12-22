/** A poll while it is being written. */
export interface PollDraft {
  question: string;
  options: string[];
  allowVoteChange: boolean;
}

export const EMPTY_POLL: PollDraft = { question: '', options: ['', ''], allowVoteChange: true };
