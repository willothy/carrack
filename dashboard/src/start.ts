import { createMiddleware, createStart } from '@tanstack/react-start'
import { setResponseHeader, setResponseStatus } from '@tanstack/react-start/server'
import { resolveTarget } from './server/target'

/**
 * Every page gets a fresh nonce and a strict policy: scripts and styles only from this origin or carrying the nonce,
 * and network access only to this origin, the resolved Carrack server, and (on the hosted dashboard, for the Self-host
 * area) Carrack Cloud. The router stamps the nonce on what it renders.
 */
const securityHeaders = createMiddleware().server(async ({ request, next }) => {
  const nonce = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(16))))
  const resolved = await resolveTarget(request)
  const connect = ["'self'"]
  if (resolved.ok) {
    connect.push(resolved.target.apiUrl)
    if (resolved.target.mode === 'hosted' && resolved.target.cloud) connect.push(resolved.target.cloud.url)
  } else if (request.headers.get('accept')?.includes('text/html')) {
    setResponseStatus(resolved.reason === 'unknown' ? 404 : 503)
  }
  if (!import.meta.env.DEV) {
    setResponseHeader(
      'Content-Security-Policy',
      [
        "default-src 'none'",
        `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'`,
        `style-src 'self' 'nonce-${nonce}'`,
        "img-src 'self' data:",
        "font-src 'self'",
        `connect-src ${[...new Set(connect)].join(' ')}`,
        "manifest-src 'self'",
        "base-uri 'none'",
        "form-action 'self'",
        "frame-ancestors 'none'",
        "object-src 'none'",
      ].join('; '),
    )
  }
  setResponseHeader('Referrer-Policy', 'no-referrer')
  setResponseHeader('X-Content-Type-Options', 'nosniff')
  setResponseHeader('X-Frame-Options', 'DENY')
  return next({ context: { nonce } })
})

export const startInstance = createStart(() => ({ requestMiddleware: [securityHeaders] }))
