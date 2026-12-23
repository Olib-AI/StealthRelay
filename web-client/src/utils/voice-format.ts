/**
 * How this browser records a voice message, or null if only in ways the StealthOS app cannot play:
 * iPhones open neither WebM nor Ogg. AAC is asked for by name, as Chrome's plain MP4 may hold Opus.
 */
export function voiceMimeType(isSupported: (type: string) => boolean): string | null {
  return ['audio/mp4;codecs=mp4a.40.2', 'audio/mp4'].find(isSupported) ?? null;
}
