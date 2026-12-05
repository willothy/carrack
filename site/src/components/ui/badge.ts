import { cva, type VariantProps } from 'class-variance-authority'
import { cn } from 'cn'

// The dashboard's shadcn badge (dashboard/src/components/ui/badge.tsx).
const variants = cva(
  'inline-flex h-5 w-fit shrink-0 items-center justify-center gap-1 overflow-hidden rounded-md border border-transparent px-1.5 py-0.5 text-xs font-medium whitespace-nowrap [&>svg]:pointer-events-none [&>svg]:size-3!',
  {
    variants: {
      variant: {
        default: 'bg-primary text-primary-foreground',
        secondary: 'bg-secondary text-secondary-foreground',
        outline: 'border-border text-foreground',
        info: 'bg-primary-soft text-primary-text',
        success: 'bg-success-soft text-success',
        warning: 'bg-warning-soft text-warning',
      },
    },
    defaultVariants: { variant: 'default' },
  },
)

export const badgeVariants = (props?: VariantProps<typeof variants>, className?: string) => cn(variants(props), className)
