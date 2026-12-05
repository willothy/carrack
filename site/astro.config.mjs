import sitemap from '@astrojs/sitemap'
import tailwindcss from '@tailwindcss/vite'
import { defineConfig } from 'astro/config'

export default defineConfig({
  site: 'https://carrack.dev',
  integrations: [sitemap({ filter: (page) => !page.endsWith('/404/') })],
  build: { inlineStylesheets: 'always' },
  vite: { plugins: [tailwindcss()] },
})
