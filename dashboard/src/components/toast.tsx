import { useSyncExternalStore } from 'react'
import { CheckIcon } from './icons'

/**
 * A single quiet confirmation in the corner. Toasts are rare here (after creating or revoking something), so a
 * tiny store beats a dependency, and it needs no injected styles under the CSP.
 */
type Toast = { id: number; message: string }

let toasts: Toast[] = []
let nextId = 1
const listeners = new Set<() => void>()
const emit = () => listeners.forEach((listener) => listener())

export function toast(message: string) {
  const id = nextId++
  toasts = [...toasts.slice(-2), { id, message }]
  emit()
  setTimeout(() => {
    toasts = toasts.filter((t) => t.id !== id)
    emit()
  }, 3200)
}

const none: Toast[] = []

export function Toaster() {
  const list = useSyncExternalStore(
    (listener) => {
      listeners.add(listener)
      return () => listeners.delete(listener)
    },
    () => toasts,
    () => none,
  )
  return (
    <div aria-live="polite" className="pointer-events-none fixed right-4 bottom-4 z-[60] flex flex-col items-end gap-2">
      {list.map((t) => (
        <div
          key={t.id}
          className="toast-in flex items-center gap-2 rounded-lg border border-line bg-panel px-3 py-2 text-[13px] shadow-pop"
        >
          <CheckIcon size={14} className="text-success" />
          {t.message}
        </div>
      ))}
    </div>
  )
}
