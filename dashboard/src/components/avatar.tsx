import { Blobatar } from '@blobatar/react'
import { cn } from '@/lib/utils'

/**
 * A user's, org's, or team's avatar: the picture their sign-in provides, else a blobatar generated from their id, so
 * changing a name or email keeps the same face. Generated in the browser from the id alone: nothing is stored or
 * fetched.
 */
export function Avatar({ id, picture, size = 32, square, className }: { id: string; picture?: string | null; size?: number; square?: boolean; className?: string }) {
  const shape = cn('shrink-0 select-none', square ? 'rounded-md' : 'rounded-full', className)
  if (picture) return <img src={picture} alt="" referrerPolicy="no-referrer" width={size} height={size} className={cn(shape, 'border object-cover')} />
  return <Blobatar name={id} size={size} alt="" aria-hidden="true" data-avatar={id} className={shape} />
}
