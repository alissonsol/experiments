// Requirements: GUI-001, GUI-002, DEV-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 423d4b90-ebb3-4d3a-b038-b979953e59a4
// Vitest configuration of the native frontend entry (`pnpm -C
// ui/native/src-ui test` / `coverage`). The root workspace run
// (ui/web/vitest.config.ts) also picks up test/**/*.test.ts. Coverage gate:
// >= 90 % lines over the entry modules, excluding the DOM bootstrap.
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

const root = fileURLToPath(new URL('../../..', import.meta.url));

export default defineConfig({
  root,
  resolve: {
    alias: [{ find: /^@vopnsense\/shared\/(.*)$/, replacement: `${root}ui/shared/src/$1` }],
  },
  test: {
    environment: 'happy-dom',
    setupFiles: ['ui/shared/test/setup.ts'],
    include: ['ui/native/src-ui/test/**/*.test.ts', 'ui/shared/test/parity.test.ts'],
    coverage: {
      provider: 'v8',
      include: ['ui/native/src-ui/*.ts'],
      exclude: ['ui/native/src-ui/main.ts', 'ui/native/src-ui/vitest.config.ts'],
      reportsDirectory: 'ui/native/src-ui/coverage',
      reporter: ['text-summary', 'text'],
      thresholds: { lines: 90 },
    },
  },
});
