// Requirements: DEV-005, GUI-001, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42d0c4a3-18de-4397-890a-c129d4dfe220
// Builds ui/native/src-ui/dist, the frontendDist that tauri.conf.json embeds
// into vopnsense-native: index.html, assets/app.js (esbuild bundle of the
// native entry and the shared core), assets/app.css and assets/sounds/*.wav
// (attention tones synthesised from the shared tone definitions, exactly as
// for the browser GUI). Everything is local: no CDN, no remote URL.
import { build } from 'esbuild';
import { copyFile, mkdir, rm, writeFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const pkg = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const shared = resolve(pkg, '../../shared');
const dist = join(pkg, 'dist');
const SAMPLE_RATE = 22050;

await rm(dist, { recursive: true, force: true });
await mkdir(join(dist, 'assets', 'sounds'), { recursive: true });

await build({
  entryPoints: [join(pkg, 'main.ts')],
  bundle: true,
  format: 'esm',
  target: 'es2022',
  minify: true,
  legalComments: 'none',
  outfile: join(dist, 'assets', 'app.js'),
  logLevel: 'warning',
});

await build({
  entryPoints: [join(shared, 'src', 'styles', 'app.css')],
  bundle: true,
  minify: true,
  outfile: join(dist, 'assets', 'app.css'),
  logLevel: 'warning',
});

const tones = await build({
  entryPoints: [join(shared, 'src', 'audio', 'tones.ts')],
  bundle: true,
  format: 'esm',
  platform: 'neutral',
  write: false,
  logLevel: 'warning',
});
const mod = await import(`data:text/javascript;base64,${Buffer.from(tones.outputFiles[0].text).toString('base64')}`);
for (const choice of mod.SOUND_CHOICES) {
  for (const tone of mod.TONES) {
    const wav = mod.encodeWav(mod.synthesize(mod.SOUNDS[choice][tone], SAMPLE_RATE), SAMPLE_RATE);
    await writeFile(join(dist, 'assets', 'sounds', mod.soundFileName(choice, tone)), wav);
  }
}

await copyFile(join(pkg, 'index.html'), join(dist, 'index.html'));
process.stdout.write(`built ${dist}\n`);
