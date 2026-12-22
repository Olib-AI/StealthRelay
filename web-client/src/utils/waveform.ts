/** How loud each part of a recording is, from 0 to 1, against its loudest part. */
export function waveformLevels(samples: Float32Array, count: number): number[] {
  const size = Math.floor(samples.length / count);
  if (size === 0) return [];
  const levels = Array.from({ length: count }, (_, bar) => {
    let sum = 0;
    for (let index = bar * size; index < (bar + 1) * size; index += 1) sum += (samples[index] ?? 0) ** 2;
    return Math.sqrt(sum / size);
  });
  const loudest = Math.max(...levels);
  return loudest > 0 ? levels.map((level) => level / loudest) : [];
}
