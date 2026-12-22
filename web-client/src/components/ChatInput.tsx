import { useState, useRef, useCallback, useEffect, useLayoutEffect, type ReactNode } from 'react';
import { ArrowUp, Plus, X } from 'lucide-react';
import { EMPTY_DRAFT, useChatStore } from '../stores/chat.ts';
import { fitJpeg, MAX_MEDIA_BASE64, VOICE_BITS_PER_SECOND } from '../utils/media-size.ts';
import { useWindow } from '../desktop/window-context.ts';
import { hasPointer } from '../hooks/useMediaQuery.ts';
import type { Person } from '../view-model/people.ts';
import { EMPTY_POLL } from '../view-model/poll.ts';
import { previewText } from '../view-model/transcript.ts';
import { IconButton } from '../ui/Button.tsx';
import { Notice } from '../ui/Notice.tsx';
import { Popover, PopoverItem } from '../ui/Popover.tsx';
import { cx } from '../ui/cx.ts';
import { MicIcon, PhotoIcon, PollIcon, SmileIcon, StopIcon, TrashIcon, type Icon } from '../ui/icons.tsx';
import Avatar from './Avatar.tsx';
import EmojiPicker from './EmojiPicker.tsx';
import PollDialog from './PollDialog.tsx';
import { AudioPlayer } from './VoicePlayer.tsx';

const MAX_IMAGE_DIMENSION = 1920;
const MAX_VOICE_DURATION_S = 60;
/** Eight lines, as in the app. More than that scrolls. */
const MAX_FIELD_HEIGHT = 190;
const MAX_SUGGESTIONS = 5;

/** Null: it does not fit, however small. */
function compressImage(file: File): Promise<string | null> {
  return new Promise((resolve, reject) => {
    const img = new window.Image();
    const reader = new FileReader();

    reader.onload = () => {
      img.onload = () => {
        const canvas = document.createElement('canvas');
        let { width, height } = img;

        if (width > MAX_IMAGE_DIMENSION || height > MAX_IMAGE_DIMENSION) {
          if (width > height) {
            height = Math.round((height / width) * MAX_IMAGE_DIMENSION);
            width = MAX_IMAGE_DIMENSION;
          } else {
            width = Math.round((width / height) * MAX_IMAGE_DIMENSION);
            height = MAX_IMAGE_DIMENSION;
          }
        }

        const ctx = canvas.getContext('2d');
        if (!ctx) { reject(new Error('Canvas context unavailable')); return; }
        resolve(fitJpeg((scale, quality) => {
          canvas.width = Math.max(1, Math.round(width * scale));
          canvas.height = Math.max(1, Math.round(height * scale));
          // JPEG has no transparency, and what is behind it would come out black.
          ctx.fillStyle = '#fff';
          ctx.fillRect(0, 0, canvas.width, canvas.height);
          ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
          return canvas.toDataURL('image/jpeg', quality).split(',')[1] ?? '';
        }));
      };
      img.onerror = () => reject(new Error('Failed to load image'));
      img.src = reader.result as string;
    };
    reader.onerror = () => reject(new Error('Failed to read file'));
    reader.readAsDataURL(file);
  });
}

function blobToBase64(blob: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onloadend = () => {
      const dataUrl = reader.result as string;
      const base64 = dataUrl.split(',')[1] ?? '';
      resolve(base64);
    };
    reader.onerror = () => reject(new Error('Failed to read blob'));
    reader.readAsDataURL(blob);
  });
}

interface ChatInputProps {
  /** The conversation this box belongs to. Another one gets a box of its own. */
  conversation: string;
  /** Who can be mentioned here. */
  people: readonly Person[];
  onSendMessage: (text: string, replyTo?: { messageID: string; senderName: string; previewText: string }) => void;
  onSendPoll: (question: string, options: string[], allowVoteChange: boolean) => void;
  onSendVoice: (voiceData: string, voiceDuration: number) => void;
  onSendImage: (imageData: string, caption?: string) => void;
}

function ChatInput({ conversation, people, onSendMessage, onSendPoll, onSendVoice, onSendImage }: ChatInputProps) {
  const { isWide } = useWindow();
  const { text, replyingTo } = useChatStore((s) => s.drafts[conversation] ?? EMPTY_DRAFT);
  const setDraft = useChatStore((s) => s.setDraft);
  const setText = useCallback((next: string) => setDraft(conversation, { text: next }), [conversation, setDraft]);
  const [showEmoji, setShowEmoji] = useState(false);
  const [showAttach, setShowAttach] = useState(false);
  const [showPoll, setShowPoll] = useState(false);
  const [pollDraft, setPollDraft] = useState(EMPTY_POLL);
  /** What stands after the `@` being written, or null. */
  const [mention, setMention] = useState<string | null>(null);
  const [suggestionIndex, setSuggestionIndex] = useState(0);
  const inputRef = useRef<HTMLTextAreaElement>(null);
  const emojiRef = useRef<HTMLButtonElement>(null);
  const attachRef = useRef<HTMLButtonElement>(null);
  const suggestions = mention === null
    ? []
    : people.filter((person) => person.isHere && person.name.toLowerCase().includes(mention.toLowerCase())).slice(0, MAX_SUGGESTIONS);

  // Voice recording state
  const [isRecording, setIsRecording] = useState(false);
  const [recordingDuration, setRecordingDuration] = useState(0);
  const [voicePreview, setVoicePreview] = useState<{ blob: Blob; duration: number; url: string } | null>(null);
  const mediaRecorderRef = useRef<MediaRecorder | null>(null);
  const recordingTimerRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const recordingStartRef = useRef(0);
  const audioChunksRef = useRef<Blob[]>([]);
  const streamRef = useRef<MediaStream | null>(null);

  // Image state
  const [imagePreview, setImagePreview] = useState<{ base64: string; dataUrl: string } | null>(null);
  const [imageCaption, setImageCaption] = useState('');
  const [mediaError, setMediaError] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  // Cleanup voice preview URL on unmount or change
  useEffect(() => {
    return () => {
      if (voicePreview) URL.revokeObjectURL(voicePreview.url);
    };
  }, [voicePreview]);

  function getPreferredAudioMimeType(): string {
    // Prefer mp4 (Safari supports it, and iOS can play it natively)
    if (MediaRecorder.isTypeSupported('audio/mp4')) return 'audio/mp4';
    if (MediaRecorder.isTypeSupported('audio/webm;codecs=opus')) return 'audio/webm;codecs=opus';
    if (MediaRecorder.isTypeSupported('audio/webm')) return 'audio/webm';
    if (MediaRecorder.isTypeSupported('audio/ogg;codecs=opus')) return 'audio/ogg;codecs=opus';
    return '';
  }

  /** Goes up when a recording is not wanted any more: called off, or its box is gone. */
  const recordingRef = useRef(0);

  const stopRecording = useCallback(() => {
    if (recordingTimerRef.current) {
      clearInterval(recordingTimerRef.current);
      recordingTimerRef.current = null;
    }
    const recorder = mediaRecorderRef.current;
    if (recorder && recorder.state !== 'inactive') {
      recorder.stop();
    }
  }, []);

  const startRecording = useCallback(async () => {
    setMediaError(null);
    const recording = ++recordingRef.current;
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      if (recording !== recordingRef.current) {
        stream.getTracks().forEach((t) => t.stop());
        return;
      }
      streamRef.current = stream;
      const mimeType = getPreferredAudioMimeType();
      const options: MediaRecorderOptions = { audioBitsPerSecond: VOICE_BITS_PER_SECOND, ...(mimeType ? { mimeType } : {}) };
      const recorder = new MediaRecorder(stream, options);
      mediaRecorderRef.current = recorder;
      audioChunksRef.current = [];

      recorder.ondataavailable = (e) => {
        if (e.data.size > 0) audioChunksRef.current.push(e.data);
      };

      const startTime = Date.now();
      recordingStartRef.current = startTime;

      recorder.onstop = () => {
        stream.getTracks().forEach((t) => t.stop());
        if (recording !== recordingRef.current) return;
        streamRef.current = null;
        setIsRecording(false);
        setRecordingDuration(0);
        const chunks = audioChunksRef.current;
        if (chunks.length === 0) return;
        const actualMime = recorder.mimeType || mimeType || 'audio/webm';
        const blob = new Blob(chunks, { type: actualMime });
        const duration = (Date.now() - recordingStartRef.current) / 1000;
        const url = URL.createObjectURL(blob);
        setVoicePreview({ blob, duration, url });
      };

      recorder.start(100);
      setIsRecording(true);

      recordingTimerRef.current = setInterval(() => {
        const elapsed = (Date.now() - recordingStartRef.current) / 1000;
        setRecordingDuration(elapsed);
        if (elapsed >= MAX_VOICE_DURATION_S) {
          stopRecording();
        }
      }, 200);
    } catch {
      setMediaError("This page can't use the microphone. Allow it in the browser and try again.");
    }
  }, [stopRecording]);

  function discardVoicePreview() {
    setVoicePreview(null);
  }

  const abandonRecording = useCallback(() => {
    recordingRef.current += 1;
    stopRecording();
    streamRef.current?.getTracks().forEach((t) => t.stop());
    streamRef.current = null;
  }, [stopRecording]);

  // Another conversation, the lobby, or out of the pool: the microphone goes off with this box.
  useEffect(() => abandonRecording, [abandonRecording]);

  function cancelRecording() {
    abandonRecording();
    setIsRecording(false);
    setRecordingDuration(0);
    discardVoicePreview();
  }

  async function sendVoice() {
    if (!voicePreview) return;
    try {
      const base64 = await blobToBase64(voicePreview.blob);
      if (base64.length > MAX_MEDIA_BASE64) {
        setMediaError('This voice message is too large to send.');
        return;
      }
      onSendVoice(base64, voicePreview.duration);
      discardVoicePreview();
    } catch {
      setMediaError('This voice message could not be sent. Record it again.');
    }
  }

  function handleImagePick() {
    fileInputRef.current?.click();
  }

  function handleFileChange(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    // Reset input so same file can be selected again
    e.target.value = '';
    if (file) void attachImage(file);
  }

  async function attachImage(file: File) {
    setMediaError(null);
    if (!file.type.startsWith('image/')) {
      setMediaError("That file isn't an image.");
      return;
    }

    try {
      const base64 = await compressImage(file);
      if (base64 === null) {
        setMediaError('This image is too large to send.');
        return;
      }
      const dataUrl = `data:image/jpeg;base64,${base64}`;
      setImagePreview({ base64, dataUrl });
      setImageCaption('');
    } catch {
      setMediaError('This image could not be read.');
    }
  }

  function discardImagePreview() {
    setImagePreview(null);
    setImageCaption('');
  }

  function sendImage() {
    if (!imagePreview) return;
    onSendImage(imagePreview.base64, imageCaption.trim() || undefined);
    discardImagePreview();
  }

  function formatRecordingTime(seconds: number): string {
    const m = Math.floor(seconds / 60);
    const s = Math.floor(seconds % 60);
    return `${m}:${s.toString().padStart(2, '0')}`;
  }

  const handleSend = useCallback(() => {
    const trimmed = text.trim();
    if (trimmed.length === 0) return;

    onSendMessage(
      trimmed,
      replyingTo ? { messageID: replyingTo.id, senderName: replyingTo.senderName, previewText: replyingTo.text ?? '' } : undefined,
    );
    setDraft(conversation, EMPTY_DRAFT);
    inputRef.current?.focus();
  }, [text, replyingTo, onSendMessage, conversation, setDraft]);

  function handlePollSend(question: string, options: string[], allowVoteChange: boolean) {
    onSendPoll(question, options, allowVoteChange);
    setShowPoll(false);
    setPollDraft(EMPTY_POLL);
  }

  // Grows with what is written.
  useLayoutEffect(() => {
    const field = inputRef.current;
    if (!field) return;
    field.style.height = 'auto';
    field.style.height = `${Math.min(field.scrollHeight, MAX_FIELD_HEIGHT)}px`;
  }, [text]);

  useEffect(() => {
    if (hasPointer()) inputRef.current?.focus();
  }, []);

  // Answering someone: the next thing typed is the answer.
  const replyingToId = replyingTo?.id;
  useEffect(() => {
    if (replyingToId) inputRef.current?.focus();
  }, [replyingToId]);

  function handleKeyDown(e: React.KeyboardEvent) {
    // Return that ends a composition (Japanese, Chinese, Korean) belongs to the word, not to the message.
    if (e.nativeEvent.isComposing) return;
    if (suggestions.length > 0) {
      const chosen = suggestions[suggestionIndex] ?? suggestions[0];
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
        e.preventDefault();
        const step = e.key === 'ArrowDown' ? 1 : -1;
        setSuggestionIndex((suggestionIndex + step + suggestions.length) % suggestions.length);
        return;
      }
      if ((e.key === 'Enter' || e.key === 'Tab') && !e.shiftKey && chosen) {
        e.preventDefault();
        insertMention(chosen.name);
        return;
      }
    }
    if (e.key === 'Escape') {
      if (mention !== null) setMention(null);
      else if (replyingTo) setDraft(conversation, { replyingTo: null });
      return;
    }
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      handleSend();
    }
  }

  function handleTextChange(e: React.ChangeEvent<HTMLTextAreaElement>) {
    const { value, selectionStart } = e.target;
    setText(value);
    setMention(/(?:^|\s)@([^\s@]*)$/.exec(value.slice(0, selectionStart))?.[1] ?? null);
    setSuggestionIndex(0);
  }

  function insertMention(name: string) {
    const caret = inputRef.current?.selectionStart ?? text.length;
    const start = text.lastIndexOf('@', caret - 1);
    if (start >= 0) setText(`${text.slice(0, start)}@${name} ${text.slice(caret).trimStart()}`);
    setMention(null);
    inputRef.current?.focus();
  }

  function handleEmojiSelect(emoji: string) {
    const field = inputRef.current;
    const start = field?.selectionStart ?? text.length;
    const end = field?.selectionEnd ?? start;
    setText(text.slice(0, start) + emoji + text.slice(end));
    setShowEmoji(false);
    if (hasPointer()) field?.focus();
  }

  function handlePaste(e: React.ClipboardEvent) {
    const image = [...e.clipboardData.files].find((file) => file.type.startsWith('image/'));
    if (!image) return;
    e.preventDefault();
    void attachImage(image);
  }

  const isPlain = !isRecording && voicePreview === null && imagePreview === null;
  const canSend = text.trim().length > 0;
  const chooseImage = () => { setShowAttach(false); handleImagePick(); };
  const createPoll = () => { setShowAttach(false); setShowPoll(true); };
  const record = () => void startRecording();

  const emojiButton = (
    <IconButton ref={emojiRef} icon={SmileIcon} label="Emoji" isActive={showEmoji} aria-expanded={showEmoji} onClick={() => setShowEmoji(!showEmoji)} />
  );

  // On a phone the words need the room once there are some.
  let tools = isWide || canSend ? (
    <>
      <IconButton ref={attachRef} icon={Plus} label="Attach" isActive={showAttach} aria-expanded={showAttach} onClick={() => setShowAttach(!showAttach)} />
      {emojiButton}
    </>
  ) : (
    <>
      <IconButton icon={PhotoIcon} label="Choose Image" onClick={chooseImage} />
      <IconButton icon={PollIcon} label="Create Poll" onClick={createPoll} />
      {emojiButton}
    </>
  );
  if (isRecording || voicePreview) tools = <IconButton icon={TrashIcon} label="Delete recording" tone="danger" onClick={cancelRecording} />;
  else if (imagePreview) tools = <IconButton icon={TrashIcon} label="Remove image" tone="danger" onClick={discardImagePreview} />;

  let field: ReactNode;
  if (isRecording) {
    field = (
      <span className="flex min-h-target flex-1 items-center gap-2.5 px-2">
        <span aria-hidden className="animate-recording size-2.5 shrink-0 rounded-full bg-danger" />
        <span role="status" className="flex-1 text-body">Recording</span>
        <span className="text-small text-secondary tabular-nums">{formatRecordingTime(recordingDuration)} / {formatRecordingTime(MAX_VOICE_DURATION_S)}</span>
      </span>
    );
  } else if (voicePreview) {
    field = (
      <span className="flex min-h-target min-w-0 flex-1 items-center px-1.5 text-accent [--player-time:var(--text-primary)]">
        <span className="flex w-full max-w-[320px]"><AudioPlayer url={voicePreview.url} recording={voicePreview.blob} knownDuration={voicePreview.duration} /></span>
      </span>
    );
  } else if (imagePreview) {
    field = (
      <span className="flex min-w-0 flex-1 items-end gap-2.5 p-1.5">
        <img src={imagePreview.dataUrl} alt="Image to send" className="size-16 shrink-0 rounded-md object-cover lg:size-20" />
        <input
          type="text"
          autoFocus={hasPointer()}
          autoComplete="off"
          aria-label="Caption"
          value={imageCaption}
          onChange={(e) => setImageCaption(e.target.value)}
          onKeyDown={(e) => {
            if (e.nativeEvent.isComposing) return;
            if (e.key === 'Enter') sendImage();
            if (e.key === 'Escape') discardImagePreview();
          }}
          placeholder="Add a caption…"
          className="h-8 min-w-0 flex-1 bg-transparent text-body outline-none"
        />
      </span>
    );
  } else {
    field = (
      <textarea
        ref={inputRef}
        rows={1}
        value={text}
        onChange={handleTextChange}
        onKeyDown={handleKeyDown}
        onPaste={handlePaste}
        placeholder="Message"
        aria-label="Message"
        enterKeyHint="send"
        className="block min-h-[42px] min-w-0 flex-1 resize-none bg-transparent px-3.5 py-[10.5px] text-body outline-none lg:min-h-[32px] lg:px-1.5 lg:py-[5.5px]"
      />
    );
  }

  let action = <RoundButton icon={ArrowUp} label="Send" isOff={!canSend} onClick={handleSend} />;
  if (isRecording) action = <RoundButton icon={StopIcon} label="Stop recording" isDanger onClick={stopRecording} />;
  else if (voicePreview) action = <RoundButton icon={ArrowUp} label="Send" onClick={() => void sendVoice()} />;
  else if (imagePreview) action = <RoundButton icon={ArrowUp} label="Send" onClick={sendImage} />;
  else if (!isWide && !canSend) action = <RoundButton icon={MicIcon} label="Record a voice message" onClick={record} />;

  const reply = replyingTo && (
    <div className="flex items-center gap-2 pl-1.5">
      <div className="min-w-0 flex-1 border-l-2 border-accent pl-2.5">
        <p className="truncate text-caption font-semibold text-accent">Replying to {replyingTo.senderName}</p>
        <p className="truncate text-small text-secondary">{previewText(replyingTo)}</p>
      </div>
      <IconButton icon={X} label="Cancel reply" onClick={() => setDraft(conversation, { replyingTo: null })} />
    </div>
  );

  return (
    <div
      className={cx('shrink-0', isWide ? 'px-(--pane-margin) pb-3' : 'border-t border-separator bg-surface px-1.5 py-1.5')}
      onDragOver={(e) => e.preventDefault()}
      onDrop={(e) => {
        const file = e.dataTransfer.files[0];
        if (!file) return;
        e.preventDefault();
        void attachImage(file);
      }}
    >
      <div className="relative mx-auto w-full max-w-[780px] space-y-2">
        {suggestions.length > 0 && (
          <div role="listbox" aria-label="Mention someone" className="absolute bottom-full left-0 z-30 mb-2 w-[min(320px,100%)] rounded-md border border-border bg-surface-elevated p-1 shadow-floating">
            {suggestions.map((person, index) => (
              <button
                key={person.peerId}
                type="button"
                role="option"
                aria-selected={index === suggestionIndex}
                tabIndex={-1}
                onPointerDown={(e) => e.preventDefault()}
                onClick={() => insertMention(person.name)}
                className={cx('flex min-h-[44px] w-full items-center gap-2.5 rounded-sm px-2 text-left lg:min-h-[36px]', index === suggestionIndex ? 'tint-accent' : 'hover:bg-surface-secondary')}
              >
                <Avatar emoji={person.avatarEmoji} colorIndex={person.avatarColorIndex} size="xs" />
                <span className="truncate text-body">{person.name}</span>
              </button>
            ))}
          </div>
        )}

        {mediaError && (
          <Notice
            role="alert"
            trailing={<button type="button" aria-label="Dismiss" title="Dismiss" onClick={() => setMediaError(null)} className="relative -my-1 flex size-7 items-center justify-center text-secondary after:absolute after:-inset-2"><X aria-hidden className="size-4" /></button>}
          >
            {mediaError}
          </Notice>
        )}

        {isWide ? (
          <div className="rounded-lg border border-border bg-surface p-1.5 transition-colors focus-within:border-field-border keyboard-focus:border-accent keyboard-focus:ring-1 keyboard-focus:ring-accent">
            {reply && <div className="pb-1.5">{reply}</div>}
            <div className="flex items-end gap-0.5">
              {tools}
              {field}
              {isPlain && <IconButton icon={MicIcon} label="Record a voice message" onClick={record} />}
              {action}
            </div>
          </div>
        ) : (
          <>
            {reply}
            <div className="flex items-end gap-1.5">
              <div className="flex shrink-0">{tools}</div>
              <div className="flex min-w-0 flex-1 rounded-[22px] border border-border bg-background focus-within:border-field-border keyboard-focus:border-accent">{field}</div>
              {action}
            </div>
          </>
        )}

        <input ref={fileInputRef} type="file" accept="image/*" onChange={handleFileChange} className="hidden" />
      </div>

      {showEmoji && <EmojiPicker anchor={emojiRef} onSelect={handleEmojiSelect} onClose={() => setShowEmoji(false)} />}
      {showAttach && (
        <Popover anchor={attachRef} label="Attach" onClose={() => setShowAttach(false)}>
          <div className="p-1">
            <PopoverItem icon={<PhotoIcon aria-hidden className="size-[18px]" />} onClick={chooseImage}>Choose Image…</PopoverItem>
            <PopoverItem icon={<PollIcon aria-hidden className="size-[18px]" />} onClick={createPoll}>Create Poll</PopoverItem>
          </div>
        </Popover>
      )}
      {showPoll && <PollDialog draft={pollDraft} onChange={setPollDraft} onSend={handlePollSend} onClose={() => setShowPoll(false)} />}
    </div>
  );
}

interface RoundButtonProps {
  icon: Icon;
  label: string;
  /** Nothing to send yet. */
  isOff?: boolean;
  isDanger?: boolean;
  onClick: () => void;
}

/** The round button at the right end of the message field. */
function RoundButton({ icon: Icon, label, isOff, isDanger, onClick }: RoundButtonProps) {
  return (
    <button type="button" aria-label={label} title={label} disabled={isOff} onClick={onClick} className="group/round flex size-target shrink-0 items-center justify-center enabled:active:opacity-85">
      <span
        className={cx(
          'flex size-10 items-center justify-center rounded-full transition-colors lg:size-7',
          isOff ? 'bg-surface-secondary text-tertiary' : isDanger ? 'bg-danger text-on-danger' : 'bg-accent text-on-accent',
        )}
      >
        <Icon aria-hidden className="size-5 [stroke-width:2.6] lg:size-4" />
      </span>
    </button>
  );
}

export default ChatInput;
