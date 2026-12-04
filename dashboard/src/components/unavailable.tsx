import type { ReactNode } from 'react'
import { isMissingEndpoint } from '../lib/api'
import { EmptyState, ErrorState } from './states'

/** For screens backed by phase 3 endpoints: explain a server that lacks them instead of showing an error. */
export function QueryFailure({ error, retry, feature, icon }: { error: unknown; retry: () => void; feature: string; icon: ReactNode }) {
  if (isMissingEndpoint(error)) {
    return (
      <EmptyState icon={icon} title={`${feature} is not available on this server`}>
        Upgrade Gantry to a release with single sign-on and teams to use it.
      </EmptyState>
    )
  }
  return <ErrorState error={error} retry={retry} />
}
