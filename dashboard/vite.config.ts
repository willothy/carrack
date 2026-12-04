import tailwindcss from '@tailwindcss/vite'
import { tanstackStart } from '@tanstack/react-start/plugin/vite'
import viteReact from '@vitejs/plugin-react'
import { nitro } from 'nitro/vite'
import { defineConfig } from 'vite'

// Until the Gantry server sends CORS headers, `GANTRY_DEV_PROXY=http://localhost:5480 pnpm dev` serves its API
// from the dashboard's own origin.
const proxy = process.env.GANTRY_DEV_PROXY

export default defineConfig({
  server: { port: Number(process.env.PORT ?? 3480), strictPort: true },
  resolve: { tsconfigPaths: true },
  plugins: [
    tailwindcss(),
    tanstackStart(),
    nitro({ devProxy: proxy ? { '/api/**': proxy, '/auth/**': proxy } : {} }),
    viteReact(),
  ],
})
