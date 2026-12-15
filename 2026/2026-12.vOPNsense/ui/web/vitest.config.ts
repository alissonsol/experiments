// Requirements: GUI-001, GUI-002, DEV-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4248ac01-7298-4923-b509-a28534ef2b16
// Vitest configuration for the whole GUI workspace (run from the repo root
// with `pnpm test` / `pnpm coverage`). Coverage gate: >= 90 % lines over
// ui/shared/src, ui/web/src and the native frontend entry ui/native/src-ui,
// excluding generated contract types, the DOM bootstrap entries and the
// native package's own vitest config.
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

const root = fileURLToPath(new URL('../..', import.meta.url));

export default defineConfig({
  root,
  resolve: {
    alias: [{ find: /^@vopnsense\/shared\/(.*)$/, replacement: `${root}ui/shared/src/$1` }],
  },
  test: {
    environment: 'happy-dom',
    setupFiles: ['ui/shared/test/setup.ts'],
    include: ['ui/shared/test/**/*.test.ts', 'ui/web/test/**/*.test.ts', 'ui/native/src-ui/test/**/*.test.ts'],
    coverage: {
      provider: 'v8',
      include: ['ui/shared/src/**/*.ts', 'ui/web/src/**/*.ts', 'ui/native/src-ui/*.ts'],
      exclude: ['ui/shared/src/generated/**', 'ui/web/src/main.ts', 'ui/native/src-ui/main.ts', 'ui/native/src-ui/vitest.config.ts'],
      reportsDirectory: 'ui/web/coverage',
      reporter: ['text-summary', 'text'],
      thresholds: { lines: 90 },
    },
  },
});
