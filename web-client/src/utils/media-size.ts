/**
 * The most a photo or voice note may be, in Base64 characters. Three more layers of Base64 in JSON go
 * around it, and the app before 1.7.0 ends its connection on a message of more than 1 MiB.
 */
export const MAX_MEDIA_BASE64 = 400_000;

/** Speech: a minute is about 320,000 characters. */
export const VOICE_BITS_PER_SECOND = 32_000;

const SCALES = [1, 0.75, 0.5, 0.35, 0.25, 0.15];
const QUALITIES = [0.8, 0.65, 0.5];

/** The best version of a picture that fits, or null. `encode` gives the Base64 of its JPEG. */
export function fitJpeg(encode: (scale: number, quality: number) => string, limit = MAX_MEDIA_BASE64): string | null {
  for (const scale of SCALES) {
    for (const quality of QUALITIES) {
      const base64 = encode(scale, quality);
      if (base64.length > 0 && base64.length <= limit) return base64;
    }
  }
  return null;
}
