import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import { resolve, sep } from 'path'
import fs from 'fs'
import { publicDistribution } from './src/distribution/profile'

export default defineConfig(({ mode }) => ({
  plugins: [
    react(),
    {
      name: 'reserved-composition-guard',
      generateBundle(_options, bundle) {
        if (!publicDistribution && mode !== 'public-pilot') return
        for (const chunk of Object.values(bundle)) {
          if (chunk.type !== 'chunk') continue
          for (const id of Object.keys(chunk.modules)) {
            if (id.includes('/frontend/private/') || id.endsWith('/distribution/private.tsx')) {
              this.error('Reserved Cloud component entered the public bundle')
            }
          }
        }
      },
    },
    // Serve marketing/ static HTML files during dev (e.g. /marketing/compare.html)
    {
      name: 'serve-marketing',
      configureServer(server) {
        const marketingRoot = resolve(__dirname, '..', 'marketing')
        server.middlewares.use((req, res, next) => {
          if (req.url?.startsWith('/marketing/')) {
            // Decode and strip the query string before resolving, then confirm
            // the resolved path stays inside marketingRoot — otherwise a request
            // like /marketing/../../etc/passwd could escape the directory.
            const urlPath = decodeURIComponent(req.url.split('?')[0])
            const filePath = resolve(__dirname, '..', urlPath.slice(1))
            const contained = filePath === marketingRoot || filePath.startsWith(marketingRoot + sep)
            if (contained && fs.existsSync(filePath) && fs.statSync(filePath).isFile()) {
              res.setHeader('Content-Type', 'text/html; charset=utf-8')
              fs.createReadStream(filePath).pipe(res)
              return
            }
          }
          next()
        })
      },
    },
  ],
  resolve: {
    alias: {
      '@': resolve(__dirname, 'src'),
      '@distribution': resolve(__dirname, mode === 'public-pilot' ? 'src/distribution/public.tsx' : 'src/distribution/selected.tsx'),
    },
  },
  server: {
    port: 5173,
    proxy: {
      '/api': 'http://localhost:8080',
      // Proxy tenant OIDC endpoints during dev
      '/healthz': 'http://localhost:8080',
    },
  },
  build: {
    outDir: mode === 'public-pilot' ? '../build/frontend-public-pilot' : '../build/frontend',
    emptyOutDir: true,
  },
}))
