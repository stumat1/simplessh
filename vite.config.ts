import { resolve } from 'node:path'
import { defineConfig } from 'vite'

// Tauri runs this via beforeDevCommand / beforeBuildCommand (src-tauri/tauri.conf.json).
export default defineConfig({
  root: 'src',
  build: {
    outDir: resolve(import.meta.dirname, 'dist'),
    emptyOutDir: true
  },
  // Tauri expects a fixed dev port and fails fast if it's taken.
  server: {
    port: 5173,
    strictPort: true
  },
  clearScreen: false
})
