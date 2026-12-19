import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// The browser talks only to the Vite dev server; /api is proxied to the backend
// server-side, so only the frontend port needs to be reachable. Override the
// target with VITE_API_TARGET.
const apiTarget = process.env.VITE_API_TARGET || 'http://localhost:8000'

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  server: {
    host: true,
    // Allow access via any hostname/IP (e.g. when the dev server runs in a
    // container reached through a mapped port). Dev-only; ignored by `vite build`.
    allowedHosts: true,
    proxy: {
      '/api': { target: apiTarget, changeOrigin: true },
    },
  },
})
