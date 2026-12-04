import { queryOptions } from '@tanstack/react-query'
import type { OrgScope } from './context'

/** Query definitions shared by the screens and the navigation's feature checks, so both hit one cache entry. */
export const queries = {
  registries: ({ org, client }: OrgScope) =>
    queryOptions({ queryKey: [org.slug, 'registries'], queryFn: () => client.registries(org.slug) }),
  registry: ({ org, client }: OrgScope, registry: string) =>
    queryOptions({ queryKey: [org.slug, 'registries', registry], queryFn: () => client.registry(org.slug, registry) }),
  tokens: ({ org, client }: OrgScope) => queryOptions({ queryKey: [org.slug, 'tokens'], queryFn: () => client.tokens(org.slug) }),
  verifyAudit: ({ org, client }: OrgScope) =>
    queryOptions({ queryKey: [org.slug, 'audit', 'verify'], queryFn: () => client.verifyAudit(org.slug), staleTime: 60_000 }),
  members: ({ org, client }: OrgScope) =>
    queryOptions({ queryKey: [org.slug, 'members'], queryFn: () => client.members(org.slug), retry: false }),
  teams: ({ org, client }: OrgScope) => queryOptions({ queryKey: [org.slug, 'teams'], queryFn: () => client.teams(org.slug), retry: false }),
  sso: ({ org, client }: OrgScope) => queryOptions({ queryKey: [org.slug, 'sso'], queryFn: () => client.sso(org.slug), retry: false }),
  invitations: ({ org, client }: OrgScope) =>
    queryOptions({ queryKey: [org.slug, 'invitations'], queryFn: () => client.invitations(org.slug), retry: false }),
  domains: ({ org, client }: OrgScope) => queryOptions({ queryKey: [org.slug, 'domains'], queryFn: () => client.domains(org.slug), retry: false }),
  trustPolicies: ({ org, client }: OrgScope) =>
    queryOptions({ queryKey: [org.slug, 'trust-policies'], queryFn: () => client.trustPolicies(org.slug), retry: false }),
}
