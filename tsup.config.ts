import { defineConfig } from 'tsup';

export default defineConfig({
  entry: ['src/extension.ts', 'src/scanWorker.ts'],
  format: ['cjs'],
  outDir: 'dist',
  external: ['vscode'],
  // vsce packages with --no-dependencies, so runtime deps must be inlined.
  noExternal: ['acorn'],
});
