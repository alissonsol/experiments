// Requirements: GUI-001, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42eaf827-07e1-408e-b8b4-56e51322b978
// Procedurally synthesised attention sounds (D11): one tone for success and
// another for failure or critical items, in three sound choices. No
// recorded or copyrighted audio is used; the same samples are rendered at
// runtime (Web Audio buffers) and written as WAV files at build time.
import type { SoundChoice, Tone } from '../generated/index';

/** One note of a sound. */
export interface Note {
  readonly freq: number;
  readonly ms: number;
  /** Oscillator shape. */
  readonly wave: 'sine' | 'square' | 'triangle';
  /** Exponential decay rate (1/s); 0 = flat with short fades. */
  readonly decay: number;
}

/** Every sound choice and tone. */
export const SOUND_CHOICES: readonly SoundChoice[] = ['chime', 'bell', 'beep'];
/** Both tones. */
export const TONES: readonly Tone[] = ['success', 'alert'];

/** Note sequences per sound choice and tone. */
export const SOUNDS: Record<SoundChoice, Record<Tone, readonly Note[]>> = {
  chime: {
    success: [
      { freq: 659.25, ms: 160, wave: 'sine', decay: 6 },
      { freq: 987.77, ms: 320, wave: 'sine', decay: 5 },
    ],
    alert: [
      { freq: 880, ms: 180, wave: 'triangle', decay: 3 },
      { freq: 587.33, ms: 180, wave: 'triangle', decay: 3 },
      { freq: 880, ms: 180, wave: 'triangle', decay: 3 },
      { freq: 587.33, ms: 260, wave: 'triangle', decay: 3 },
    ],
  },
  bell: {
    success: [{ freq: 1046.5, ms: 600, wave: 'sine', decay: 4 }],
    alert: [
      { freq: 783.99, ms: 350, wave: 'sine', decay: 3 },
      { freq: 783.99, ms: 350, wave: 'sine', decay: 3 },
    ],
  },
  beep: {
    success: [{ freq: 1000, ms: 150, wave: 'square', decay: 0 }],
    alert: [
      { freq: 1200, ms: 120, wave: 'square', decay: 0 },
      { freq: 0, ms: 80, wave: 'square', decay: 0 },
      { freq: 1200, ms: 120, wave: 'square', decay: 0 },
      { freq: 0, ms: 80, wave: 'square', decay: 0 },
      { freq: 1200, ms: 120, wave: 'square', decay: 0 },
    ],
  },
};

function osc(wave: Note['wave'], phase: number): number {
  const p = phase - Math.floor(phase);
  switch (wave) {
    case 'sine':
      return Math.sin(2 * Math.PI * p);
    case 'square':
      return p < 0.5 ? 1 : -1;
    case 'triangle':
      return 1 - 4 * Math.abs(p - 0.5);
  }
}

/** Renders a note sequence as mono samples in [-1, 1] (peak 0.8). */
export function synthesize(notes: readonly Note[], sampleRate: number): Float32Array {
  const total = notes.reduce((n, x) => n + Math.round((x.ms / 1000) * sampleRate), 0);
  const out = new Float32Array(total);
  const fade = Math.round(0.005 * sampleRate);
  let off = 0;
  for (const n of notes) {
    const len = Math.round((n.ms / 1000) * sampleRate);
    for (let i = 0; i < len; i += 1) {
      if (n.freq <= 0) continue;
      const t = i / sampleRate;
      const env = (n.decay > 0 ? Math.exp(-n.decay * t) : 1) * Math.min(1, i / fade, (len - i) / fade);
      const amp = n.wave === 'square' ? 0.35 : 0.8;
      out[off + i] = amp * env * osc(n.wave, n.freq * t);
    }
    off += len;
  }
  return out;
}

/** Encodes mono samples as a 16-bit PCM WAV file. */
export function encodeWav(samples: Float32Array, sampleRate: number): Uint8Array {
  const dataLen = samples.length * 2;
  const buf = new ArrayBuffer(44 + dataLen);
  const v = new DataView(buf);
  const str = (o: number, s: string): void => {
    for (let i = 0; i < s.length; i += 1) v.setUint8(o + i, s.charCodeAt(i));
  };
  str(0, 'RIFF');
  v.setUint32(4, 36 + dataLen, true);
  str(8, 'WAVE');
  str(12, 'fmt ');
  v.setUint32(16, 16, true);
  v.setUint16(20, 1, true);
  v.setUint16(22, 1, true);
  v.setUint32(24, sampleRate, true);
  v.setUint32(28, sampleRate * 2, true);
  v.setUint16(32, 2, true);
  v.setUint16(34, 16, true);
  str(36, 'data');
  v.setUint32(40, dataLen, true);
  for (let i = 0; i < samples.length; i += 1) {
    const s = Math.max(-1, Math.min(1, samples[i] as number));
    v.setInt16(44 + i * 2, Math.round(s * 32767), true);
  }
  return new Uint8Array(buf);
}

/** File name of a rendered sound (`assets/sounds/<name>`). */
export function soundFileName(choice: SoundChoice, tone: Tone): string {
  return `${choice}-${tone}.wav`;
}
