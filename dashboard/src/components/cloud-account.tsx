import { useLocation } from '@tanstack/react-router'
import { useEffect, useMemo, useState } from 'react'
import { type CloudClient, createCloudClient, useCloudToken } from '@/lib/cloud'
import { useTarget } from '@/lib/context'
import { beginCloudConnect } from '@/lib/pkce'

const attemptKey = 'carrack.cloud-connect-at'

/**
 * A client for the signed-in person's Carrack Cloud account, on the hosted dashboard. Without a cloud token it runs
 * the cloud's code flow, which passes straight through for someone signed in to the cloud. A token the cloud rejects
 * right after issuing it would bounce between here and the cloud forever, so a second attempt within 15 seconds
 * stops and says so.
 */
export function useCloudAccount(): { client: CloudClient | null; stalled: boolean; connect: () => Promise<void> } {
  const target = useTarget()
  const cloudUrl = target.mode === 'hosted' && target.cloud ? target.cloud.url : ''
  const token = useCloudToken(cloudUrl)
  const href = useLocation({ select: (location) => location.href })
  const [stalled, setStalled] = useState(false)

  const connect = async () => {
    sessionStorage.setItem(attemptKey, String(Date.now()))
    window.location.assign(await beginCloudConnect(cloudUrl, href))
  }

  useEffect(() => {
    if (!cloudUrl || token) return
    const last = Number(sessionStorage.getItem(attemptKey) ?? 0)
    if (Date.now() - last < 15_000) setStalled(true)
    else void connect()
  }, [cloudUrl, token])

  const client = useMemo(() => (cloudUrl && token ? createCloudClient(cloudUrl, token.token) : null), [cloudUrl, token])
  return { client, stalled, connect }
}
