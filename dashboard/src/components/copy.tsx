import { CheckIcon, CopyIcon } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { Button } from '@/components/ui/button'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { cn } from '@/lib/utils'

/** Copies on click and confirms in place for a moment, without moving anything around it. */
export function CopyButton({ value, label = 'Copy', className }: { value: string; label?: string; className?: string }) {
  const [copied, setCopied] = useState(false)
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined)
  useEffect(() => () => clearTimeout(timer.current), [])
  return (
    <Tooltip>
      <TooltipTrigger
        render={
          <Button
            variant="ghost"
            size="icon-xs"
            aria-label={copied ? 'Copied' : label}
            className={cn('text-muted-foreground hover:text-foreground', className)}
            onClick={async () => {
              await navigator.clipboard.writeText(value)
              setCopied(true)
              clearTimeout(timer.current)
              timer.current = setTimeout(() => setCopied(false), 1400)
            }}
          />
        }
      >
        {copied ? <CheckIcon className="text-success" /> : <CopyIcon />}
      </TooltipTrigger>
      <TooltipContent>{copied ? 'Copied' : label}</TooltipContent>
    </Tooltip>
  )
}

export function CodeBlock({ code, label }: { code: string; label?: string }) {
  return (
    <div className="relative overflow-hidden rounded-lg border bg-muted/60">
      {label && <div className="border-b px-3 py-1.5 font-mono text-xs text-muted-foreground">{label}</div>}
      <pre className="overflow-x-auto px-3 py-2.5 pr-10 font-mono text-[13px] leading-relaxed">
        <code>{code}</code>
      </pre>
      <CopyButton value={code} label={label ? `Copy ${label}` : 'Copy'} className={cn('absolute right-1.5', label ? 'top-9' : 'top-2')} />
    </div>
  )
}

export function Mono({ children, className, title }: { children: React.ReactNode; className?: string; title?: string }) {
  return (
    <span title={title} className={cn('font-mono text-[13px]', className)}>
      {children}
    </span>
  )
}
