import { useEffect, useSyncExternalStore } from 'react'

export type ThemePreference = 'system' | 'light' | 'dark'
const key = 'carrack.theme'

/** Runs before first paint (from the root document) so the page never flashes the wrong theme. */
export const themeScript = `(function(){try{var p=localStorage.getItem('${key}');var d=p==='dark'||(p!=='light'&&matchMedia('(prefers-color-scheme: dark)').matches);document.documentElement.classList.toggle('dark',d)}catch(e){}})()`

const listeners = new Set<() => void>()
let current: ThemePreference | null = null

function read(): ThemePreference {
  current ??= (localStorage.getItem(key) as ThemePreference | null) ?? 'system'
  return current
}

function apply(preference: ThemePreference) {
  const dark = preference === 'dark' || (preference === 'system' && matchMedia('(prefers-color-scheme: dark)').matches)
  document.documentElement.classList.toggle('dark', dark)
}

export function setTheme(preference: ThemePreference) {
  localStorage.setItem(key, preference)
  current = preference
  apply(preference)
  for (const listener of listeners) listener()
}

/** The shared preference; following the system keeps tracking it while the page is open. */
export function useTheme(): ThemePreference {
  const preference = useSyncExternalStore(
    (listener) => {
      listeners.add(listener)
      return () => listeners.delete(listener)
    },
    read,
    () => 'system' as const,
  )
  useEffect(() => {
    if (preference !== 'system') return
    const media = matchMedia('(prefers-color-scheme: dark)')
    const onChange = () => apply('system')
    media.addEventListener('change', onChange)
    return () => media.removeEventListener('change', onChange)
  }, [preference])
  return preference
}
