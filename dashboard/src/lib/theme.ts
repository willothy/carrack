import { useEffect, useState } from 'react'

export type ThemePreference = 'system' | 'light' | 'dark'
const key = 'gantry.theme'

/** Runs before first paint (from the root document) so the page never flashes the wrong theme. */
export const themeScript = `(function(){try{var p=localStorage.getItem('${key}');var d=p==='dark'||(p!=='light'&&matchMedia('(prefers-color-scheme: dark)').matches);document.documentElement.dataset.theme=d?'dark':'light'}catch(e){}})()`

function apply(preference: ThemePreference) {
  const dark = preference === 'dark' || (preference === 'system' && matchMedia('(prefers-color-scheme: dark)').matches)
  document.documentElement.dataset.theme = dark ? 'dark' : 'light'
}

export function useTheme(): [ThemePreference, (preference: ThemePreference) => void] {
  const [preference, setPreference] = useState<ThemePreference>(() =>
    typeof window === 'undefined' ? 'system' : ((localStorage.getItem(key) as ThemePreference | null) ?? 'system'),
  )
  useEffect(() => {
    apply(preference)
    if (preference !== 'system') return
    const media = matchMedia('(prefers-color-scheme: dark)')
    const onChange = () => apply('system')
    media.addEventListener('change', onChange)
    return () => media.removeEventListener('change', onChange)
  }, [preference])
  return [
    preference,
    (next) => {
      localStorage.setItem(key, next)
      setPreference(next)
    },
  ]
}
