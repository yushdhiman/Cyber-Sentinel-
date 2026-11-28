import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import os from 'os';
import path from 'path';

const BACKEND_PORT = process.env.BACKEND_PORT || process.env.PORT || 5001;
const API_URL = process.env.VITE_API_URL || `http://localhost:${BACKEND_PORT}`;

// Use OS temp dir for Vite cache to avoid EPERM issues on Windows
const viteCacheDir = path.join(os.tmpdir(), 'cyber-sentinel-vite-cache');

export default defineConfig({
  plugins: [react()],
  cacheDir: viteCacheDir,
  define: {
    __API_URL__: JSON.stringify(API_URL),
  },
  server: {
    port: 5173,
    strictPort: false, // Auto-pick next free port if 5173 is taken
    proxy: {
      '/api': {
        target: `http://localhost:${BACKEND_PORT}`,
        changeOrigin: true,
      },
      '/socket.io': {
        target: `http://localhost:${BACKEND_PORT}`,
        ws: true,
        changeOrigin: true,
      },
    },
  },
  build: {
    chunkSizeWarningLimit: 1500,
    rollupOptions: {
      output: {
        manualChunks: {
          vendor: ['react', 'react-dom', 'react-router-dom'],
          recharts: ['recharts'],
          socket: ['socket.io-client'],
        },
      },
    },
  },
});
