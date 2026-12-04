import { createMiddleware, createStart } from '@tanstack/react-start'
import { setResponseHeader } from '@tanstack/react-start/server'
import { resolveTarget } from './server/target'

/**
 * Every page gets a fresh nonce and a strict policy: scripts and styles only from this origin or carrying the nonce,
 * and network access only to this origin and the Gantry API. The router stamps the nonce on what it renders.
 */
const securityHeaders = createMiddleware().server(({ request, next }) => {
  const nonce = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(16))))
  const resolved = resolveTarget(request)
  const api = resolved.ok ? ` ${resolved.target.apiUrl}` : ''
  if (!import.meta.env.DEV) {
    setResponseHeader(
      'Content-Security-Policy',
      [
        "default-src 'none'",
        `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'`,
        `style-src 'self' 'nonce-${nonce}'`,
        "img-src 'self' data:",
        "font-src 'self'",
        `connect-src 'self'${api}`,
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
