export function GantryMark({ size = 20 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" aria-hidden="true" className="shrink-0 text-foreground">
      <rect width="24" height="24" rx="6" fill="currentColor" />
      <path d="M6 18V8.5L12 5l6 3.5V18M9 18v-6h6v6" fill="none" stroke="var(--background)" strokeWidth="1.8" strokeLinejoin="round" />
    </svg>
  )
}
