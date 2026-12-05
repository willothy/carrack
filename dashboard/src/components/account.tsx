import { useQueryClient } from '@tanstack/react-query'
import { useNavigate } from '@tanstack/react-router'
import { createClient } from '@/lib/api'
import { revokeCloudToken } from '@/lib/cloud'
import { useTarget } from '@/lib/context'
import { credentials, removeCredential } from '@/lib/session'

/** Signs out of everything this tab holds for the target: server sessions, tokens, and the Carrack Cloud token. */
export function useSignOut() {
  const target = useTarget()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  return async () => {
    for (const credential of credentials(target.apiUrl)) {
      if (credential.kind === 'user') await createClient(target.apiUrl, { token: credential.token }).logout().catch(() => {})
      removeCredential(target.apiUrl, credential.token)
    }
    if (target.cloud) await revokeCloudToken(target.cloud.url)
    queryClient.clear()
    await navigate({ to: '/sign-in', search: {} })
  }
}
