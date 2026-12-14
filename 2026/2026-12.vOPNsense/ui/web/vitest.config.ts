// Requirements: GUI-001, GUI-002, DEV-005
// Vitest configuration for the whole GUI workspace (run from the repo root
// with `pnpm test` / `pnpm coverage`). Coverage gate: >= 90 % lines over
// ui/shared/src and ui/web/src, excluding generated contract types and the
// DOM bootstrap entry.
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
    include: ['ui/shared/test/**/*.test.ts', 'ui/web/test/**/*.test.ts', 'ui/native/src-ui/test/**/*.test.ts'],
    coverage: {
      provider: 'v8',
      include: ['ui/shared/src/**/*.ts', 'ui/web/src/**/*.ts'],
      exclude: ['ui/shared/src/generated/**', 'ui/web/src/main.ts'],
      reportsDirectory: 'ui/web/coverage',
      reporter: ['text-summary', 'text'],
      thresholds: { lines: 90 },
    },
  },
});
