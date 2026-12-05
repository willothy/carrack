import { useQueryClient } from '@tanstack/react-query'
import { useEffect, useRef } from 'react'
import { toast } from 'sonner'
import { createClient } from '@/lib/api'
import { useTarget } from '@/lib/context'
import { refreshCredential, useCredentials } from '@/lib/session'
import { adminClaimKey } from '@/routes/setup'

/**
 * Redeems the first-administrator claim that dashboard setup left in this tab, once the first SSO sign-in has a
 * session: that person becomes an instance administrator.
 */
export function useAdminClaim() {
  const target = useTarget()
  const credentials = useCredentials(target.apiUrl)
  const queryClient = useQueryClient()
  const started = useRef(false)
  const session = credentials.find((c) => c.kind === 'user')
  useEffect(() => {
    const key = adminClaimKey(target.apiUrl)
    const claim = sessionStorage.getItem(key)
    if (!claim || !session || started.current) return
    started.current = true
    sessionStorage.removeItem(key)
    createClient(target.apiUrl, { token: session.token })
      .claimInstanceAdmin(claim)
      .then(() => refreshCredential(target.apiUrl, session, target.mode !== 'self-hosted'))
      .then(async () => {
        await queryClient.invalidateQueries()
        toast.success('You are this server’s instance administrator')
      })
      .catch((error: unknown) => toast.error(error instanceof Error ? `Could not claim the server: ${error.message}` : 'Could not claim the server'))
  }, [session, target, queryClient])
}
