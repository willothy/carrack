import { createFileRoute } from '@tanstack/react-router'
import { resolveTarget } from '@/server/target'

/** Readiness: this host resolves to a Carrack server (for Carrack Cloud, the cloud answered the lookup). */
export const Route = createFileRoute('/readyz')({
  server: {
    handlers: {
      GET: async ({ request }) => {
        const result = await resolveTarget(request)
        const body = result.ok ? { status: 'ready', mode: result.target.mode } : { status: 'unavailable', reason: result.reason }
        return Response.json(body, { status: result.ok ? 200 : 503, headers: { 'cache-control': 'no-store' } })
      },
    },
  },
})
