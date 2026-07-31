import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'
import fs from 'node:fs'
import path from 'node:path'

/** B-01: falla el build si el bundle JS expone una URL absoluta hacia /api */
function assertNoAbsoluteApiUrlInBundle() {
  const API_URL_IN_BUNDLE = /https?:\/\/[^\s"'`]+?\/api/g
  const ALLOWED = /challenges\.cloudflare\.com/

  return {
    name: 'assert-no-absolute-api-url',
    closeBundle() {
      const distDir = path.resolve(process.cwd(), 'dist')
      if (!fs.existsSync(distDir)) return

      const offenders = []
      for (const file of fs.readdirSync(path.join(distDir, 'assets'))) {
        if (!file.endsWith('.js')) continue
        const content = fs.readFileSync(path.join(distDir, 'assets', file), 'utf8')
        for (const match of content.matchAll(API_URL_IN_BUNDLE)) {
          if (!ALLOWED.test(match[0])) offenders.push({ file, url: match[0] })
        }
      }

      if (offenders.length > 0) {
        const detail = offenders.map(({ file, url }) => `  ${file}: ${url}`).join('\n')
        throw new Error(
          '[B-01] El bundle de producción expone URLs absolutas de la API.\n'
          + 'Use VITE_API_URL=/api y el proxy nginx (same-origin).\n'
          + detail,
        )
      }
    },
  }
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '')
  const apiTarget = env.VITE_API_PROXY_TARGET || 'http://localhost:8001'
  const isProd = mode === 'production'

  if (isProd) {
    const apiUrl = (env.VITE_API_URL || env.VITE_API_BASE || '').trim()
    if (/^https?:\/\//i.test(apiUrl)) {
      throw new Error(
        '[B-01] VITE_API_URL no puede ser una URL absoluta en producción. '
        + 'Use /api (proxy nginx same-origin). Valor rechazado: ' + apiUrl,
      )
    }
    if (env.VITE_API_BASE?.trim()) {
      console.warn('[B-01] VITE_API_BASE está obsoleto y se ignora; use /api vía proxy nginx.')
    }
  }

  return {
    plugins: [
      react(),
      tailwindcss(),
      ...(isProd ? [assertNoAbsoluteApiUrlInBundle()] : []),
    ],
    server: {
      host: true,
      port: 3000,
      proxy: {
        '/api': {
          target: apiTarget,
          changeOrigin: true,
          secure: false,
        },
      },
    },
    preview: {
      host: '0.0.0.0',
      port: 4173,
      proxy: {
        '/api': {
          target: apiTarget,
          changeOrigin: true,
          secure: false,
        },
      },
    },
  }
})