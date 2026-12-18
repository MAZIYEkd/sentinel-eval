import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// CRITICAL: base './' ensures identical asset resolution on GitHub Pages subpaths and local builds
export default defineConfig({
  base: './',
  plugins: [react()],
  build: {
    outDir: 'dist',
    sourcemap: false,
    target: 'es2020',
  },
});
