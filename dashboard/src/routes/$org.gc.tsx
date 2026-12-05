import { createFileRoute, redirect } from '@tanstack/react-router'

/** Garbage collection moved to the instance pages. */
export const Route = createFileRoute('/$org/gc')({
  beforeLoad: () => {
    throw redirect({ to: '/admin/gc', replace: true })
  },
})
