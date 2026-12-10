import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  root: 'src/pki',
  base: './',
  plugins: [react()],
  build: { outDir: '../../dist-pki', emptyOutDir: true },
});
