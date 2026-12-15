// Requirements: GUI-001, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42e2f1db-862a-4adb-9a42-ad9265bfa73f
// Web Audio playback of the attention sounds, identical in both GUIs.
// Browsers keep an AudioContext suspended until a user gesture; `unlock()`
// is called from the login click (and any later click), and `play()` reports
// `false` while audio is blocked so the banner can say so.
import type { SoundChoice, Tone } from '../generated/index';
import { SOUNDS, synthesize } from './tones';

/** The subset of `AudioBuffer` used. */
export interface AudioBufferLike {
  getChannelData(channel: number): Float32Array;
}

/** The subset of `AudioContext` used (a fake implements it in tests). */
export interface AudioContextLike {
  readonly state: string;
  readonly sampleRate: number;
  readonly destination: unknown;
  resume(): Promise<void>;
  createBuffer(channels: number, length: number, sampleRate: number): AudioBufferLike;
  createBufferSource(): {
    buffer: AudioBufferLike | null;
    connect(node: unknown): unknown;
    start(when?: number): void;
  };
  createGain(): { gain: { value: number }; connect(node: unknown): unknown };
}

/** Plays attention sounds. */
export interface AudioEngine {
  /** True when the last attempt to play or unlock was blocked. */
  readonly blocked: boolean;
  /** Resumes audio after a user gesture; resolves true when running. */
  unlock(): Promise<boolean>;
  /** Plays a tone; returns false when audio is blocked or unavailable. */
  play(tone: Tone, sound: SoundChoice, volumePct: number): boolean;
}

/** Web Audio implementation. */
export class WebAudioEngine implements AudioEngine {
  private ctx: AudioContextLike | null = null;
  private readonly buffers = new Map<string, AudioBufferLike>();
  private blockedFlag = false;

  constructor(private readonly factory: () => AudioContextLike | null) {}

  get blocked(): boolean {
    return this.blockedFlag;
  }

  private context(): AudioContextLike | null {
    if (!this.ctx) {
      try {
        this.ctx = this.factory();
      } catch {
        this.ctx = null;
      }
    }
    return this.ctx;
  }

  async unlock(): Promise<boolean> {
    const ctx = this.context();
    if (!ctx) {
      this.blockedFlag = true;
      return false;
    }
    try {
      if (ctx.state !== 'running') await ctx.resume();
    } catch {
      // Still suspended; reported below.
    }
    this.blockedFlag = ctx.state !== 'running';
    return !this.blockedFlag;
  }

  play(tone: Tone, sound: SoundChoice, volumePct: number): boolean {
    const ctx = this.context();
    if (!ctx || ctx.state !== 'running') {
      this.blockedFlag = true;
      return false;
    }
    this.blockedFlag = false;
    const key = `${sound}/${tone}`;
    let buf = this.buffers.get(key);
    if (!buf) {
      const samples = synthesize(SOUNDS[sound][tone], ctx.sampleRate);
      buf = ctx.createBuffer(1, samples.length, ctx.sampleRate);
      buf.getChannelData(0).set(samples);
      this.buffers.set(key, buf);
    }
    const src = ctx.createBufferSource();
    src.buffer = buf;
    const gain = ctx.createGain();
    gain.gain.value = Math.max(0, Math.min(100, volumePct)) / 100;
    src.connect(gain);
    gain.connect(ctx.destination);
    src.start();
    return true;
  }
}

/** Creates the browser's AudioContext, if any. */
export function browserAudioContext(): AudioContextLike | null {
  const g = globalThis as unknown as { AudioContext?: new () => AudioContextLike };
  return g.AudioContext ? new g.AudioContext() : null;
}
