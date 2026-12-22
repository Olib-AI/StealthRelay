import { useEffect, useMemo, useRef, useState } from 'react';
import { cx } from '../ui/cx.ts';
import { PauseIcon, PlayIcon } from '../ui/icons.tsx';
import { base64Decode } from '../utils/base64.ts';
import { waveformLevels } from '../utils/waveform.ts';

function detectAudioMimeType(base64: string): string {
  // Check first bytes for file signatures
  // ftyp = MP4/M4A, OggS = Ogg/Opus, 1a45dfa3 = WebM
  if (base64.startsWith('T2dn')) return 'audio/ogg';
  if (base64.startsWith('GkXf')) return 'audio/webm';
  // iOS sends m4a, which is an mp4 container.
  return 'audio/mp4';
}

function formatDuration(seconds: number): string {
  const m = Math.floor(seconds / 60);
  const s = Math.floor(seconds % 60);
  return `${m}:${s.toString().padStart(2, '0')}`;
}

const BARS = 26;
/** What stands there until the recording is read, and if this browser can't read it. */
const FLAT = Array.from({ length: BARS }, () => 0.12);

/** The recording's own shape. Nothing is made up: what can't be read stays a flat line. */
function useWaveform(recording: string | Blob): readonly number[] {
  const [levels, setLevels] = useState<readonly number[]>(FLAT);
  useEffect(() => {
    let isCurrent = true;
    async function read() {
      // Not by its URL: this page's policy lets it fetch from nowhere but its own origin.
      const bytes = typeof recording === 'string' ? base64Decode(recording).slice().buffer : await recording.arrayBuffer();
      const audio = await new OfflineAudioContext(1, 1, 22_050).decodeAudioData(bytes);
      const found = waveformLevels(audio.getChannelData(0), BARS);
      if (isCurrent && found.length > 0) setLevels(found);
    }
    read().catch(() => {});
    return () => { isCurrent = false; };
  }, [recording]);
  return levels;
}

/** Drawn in the color of the text around it, so it fits a bubble of either side and the recorder. */
function PlayerBar({ levels, isPlaying, onToggle, position, duration }: { levels: readonly number[]; isPlaying: boolean; onToggle: () => void; position: number; duration: number }) {
  const played = duration > 0 ? position / duration : 0;
  const Icon = isPlaying ? PauseIcon : PlayIcon;
  return (
    <div className="flex min-w-0 flex-1 items-center gap-2.5">
      <button
        type="button"
        aria-label={isPlaying ? 'Pause' : 'Play'}
        onClick={onToggle}
        className="relative flex size-[30px] shrink-0 items-center justify-center rounded-full bg-current/18 after:absolute after:-inset-[7px] hover:bg-current/26"
      >
        <Icon aria-hidden className="size-3.5" />
      </button>
      <span aria-hidden className="flex h-6 min-w-0 flex-1 items-center gap-[2px] overflow-hidden">
        {levels.map((level, index) => (
          <span key={index} className={cx('min-w-[2px] flex-1 rounded-full bg-current', (index + 0.5) / BARS > played && 'opacity-45')} style={{ height: `${Math.round(12 + level * 88)}%` }} />
        ))}
      </span>
      <span className="min-w-8 shrink-0 text-right text-small text-(--player-time,currentColor) tabular-nums">{formatDuration(isPlaying || position > 0 ? position : duration)}</span>
    </div>
  );
}

/** Plays what a URL holds. The recorder's preview and a sent note are the same control. */
export function AudioPlayer({ url, recording, knownDuration }: { url: string; /** The same as Base64 or a file, for its shape. */ recording: string | Blob; knownDuration?: number }) {
  const [isPlaying, setIsPlaying] = useState(false);
  const [currentTime, setCurrentTime] = useState(0);
  const [duration, setDuration] = useState(knownDuration ?? 0);
  const audioRef = useRef<HTMLAudioElement | null>(null);
  const levels = useWaveform(recording);

  useEffect(() => {
    const audio = new Audio(url);
    audioRef.current = audio;

    function handleTimeUpdate() {
      setCurrentTime(audio.currentTime);
    }
    function handleLoadedMetadata() {
      if (audio.duration && isFinite(audio.duration)) {
        setDuration(audio.duration);
      }
    }
    function handleEnded() {
      setIsPlaying(false);
      setCurrentTime(0);
    }

    audio.addEventListener('timeupdate', handleTimeUpdate);
    audio.addEventListener('loadedmetadata', handleLoadedMetadata);
    audio.addEventListener('ended', handleEnded);

    return () => {
      audio.removeEventListener('timeupdate', handleTimeUpdate);
      audio.removeEventListener('loadedmetadata', handleLoadedMetadata);
      audio.removeEventListener('ended', handleEnded);
      audio.pause();
      audioRef.current = null;
    };
  }, [url]);

  function togglePlay() {
    const audio = audioRef.current;
    if (!audio) return;
    if (isPlaying) {
      audio.pause();
      setIsPlaying(false);
    } else {
      audio.play().then(() => setIsPlaying(true)).catch(() => setIsPlaying(false));
    }
  }

  return <PlayerBar levels={levels} isPlaying={isPlaying} onToggle={togglePlay} position={currentTime} duration={duration} />;
}

export function VoicePlayer({ voiceData, voiceDuration }: { voiceData: string; voiceDuration?: number }) {
  // A data URL: immune to React strict mode double-mount and revocation race conditions
  const url = useMemo(() => `data:${detectAudioMimeType(voiceData)};base64,${voiceData}`, [voiceData]);
  return <AudioPlayer url={url} recording={voiceData} knownDuration={voiceDuration} />;
}
