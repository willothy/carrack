import type { ReactNode } from 'react'
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group'

/** A single choice among a few options, as a segmented control. It never ends up with nothing selected. */
export function Choice<T extends string>({
  value,
  onChange,
  options,
  label,
}: {
  value: T
  onChange: (value: T) => void
  options: { value: T; label: ReactNode }[]
  label: string
}) {
  return (
    <ToggleGroup
      aria-label={label}
      variant="outline"
      spacing={0}
      value={[value]}
      onValueChange={(values) => {
        const next = values[0] as T | undefined
        if (next) onChange(next)
      }}
      className="bg-card"
    >
      {options.map((option) => (
        <ToggleGroupItem key={option.value} value={option.value} className="px-3 aria-pressed:bg-accent aria-pressed:text-foreground text-muted-foreground">
          {option.label}
        </ToggleGroupItem>
      ))}
    </ToggleGroup>
  )
}
