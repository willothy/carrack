import { createContext, useContext } from 'react'
import type { Target } from '../server/target'
import type { Client, Org, Role } from './api'
import type { CloudClient, CloudMe } from './cloud'
import type { Credential } from './session'

export const TargetContext = createContext<Target | null>(null)

export function useTarget(): Target {
  const target = useContext(TargetContext)
  if (!target) throw new Error('useTarget outside the root route')
  return target
}

export type OrgScope = {
  org: Org
  role: Role
  isAdmin: boolean
  client: Client
  credential: Credential
}

export const OrgContext = createContext<OrgScope | null>(null)

export function useOrg(): OrgScope {
  const scope = useContext(OrgContext)
  if (!scope) throw new Error('useOrg outside an org route')
  return scope
}

export type CloudScope = { cloudUrl: string; client: CloudClient; me: CloudMe }

export const CloudContext = createContext<CloudScope | null>(null)

export function useCloud(): CloudScope {
  const scope = useContext(CloudContext)
  if (!scope) throw new Error('useCloud outside the Self-host area')
  return scope
}
