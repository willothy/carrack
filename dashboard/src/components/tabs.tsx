import type { ReactNode } from 'react'
import { cx } from './ui'

/** Tabs that live in the URL, so they survive reloads and can be linked. */
export function Tabs<T extends string>({ value, tabs, onSelect }: { value: T; tabs: { value: T; label: ReactNode }[]; onSelect: (value: T) => void }) {
  return (
    <div role="tablist" className="mb-5 flex gap-5 border-b border-line">
      {tabs.map((tab) => (
        <button
          key={tab.value}
          type="button"
          role="tab"
          aria-selected={value === tab.value}
          onClick={() => onSelect(tab.value)}
          className={cx(
            '-mb-px flex h-9 items-center gap-1.5 border-b-2 text-[13px] font-medium transition-colors duration-100',
            value === tab.value ? 'border-fg text-fg' : 'border-transparent text-muted hover:text-fg',
          )}
        >
          {tab.label}
        </button>
      ))}
    </div>
  )
}
