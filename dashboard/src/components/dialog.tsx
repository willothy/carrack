import { Dialog as Base } from '@base-ui/react/dialog'
import { type ReactNode, useRef } from 'react'
import { XIcon } from './icons'
import { Button, cx } from './ui'

/**
 * Modals stay centered and enter with a short scale and fade; exits are faster than entries so dismissing feels
 * immediate.
 */
export function Dialog({
  open,
  onOpenChange,
  title,
  description,
  children,
  footer,
  width = 'md',
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  title: ReactNode
  description?: ReactNode
  children?: ReactNode
  footer?: ReactNode
  width?: 'sm' | 'md' | 'lg'
}) {
  // Controlled dialogs have no Trigger, so remember what opened them and hand focus back on close.
  const opener = useRef<HTMLElement | null>(null)
  const wasOpen = useRef(false)
  if (open && !wasOpen.current && typeof document !== 'undefined') opener.current = document.activeElement as HTMLElement | null
  wasOpen.current = open
  return (
    <Base.Root open={open} onOpenChange={onOpenChange}>
      <Base.Portal>
        <Base.Backdrop className="fixed inset-0 z-40 bg-black/30 transition-opacity duration-200 ease-out data-[ending-style]:opacity-0 data-[ending-style]:duration-100 data-[starting-style]:opacity-0 dark:bg-black/50" />
        <Base.Viewport className="fixed inset-0 z-50 grid place-items-center overflow-y-auto p-4">
          <Base.Popup
            finalFocus={() => (opener.current?.isConnected ? opener.current : true)}
            className={cx(
              'flex max-h-[calc(100dvh-2rem)] w-full flex-col rounded-xl border border-line bg-panel shadow-pop outline-none',
              'transition-[opacity,transform] duration-200 ease-[var(--ease-out)] data-[ending-style]:scale-[0.98] data-[ending-style]:opacity-0 data-[ending-style]:duration-100 data-[starting-style]:scale-[0.96] data-[starting-style]:opacity-0',
              { sm: 'max-w-sm', md: 'max-w-lg', lg: 'max-w-2xl' }[width],
            )}
          >
            <div className="flex items-start justify-between gap-4 px-5 pt-4 pb-3">
              <div className="flex flex-col gap-1">
                <Base.Title className="text-[15px] font-semibold tracking-[-0.01em]">{title}</Base.Title>
                {description && <Base.Description className="text-[13px] text-muted">{description}</Base.Description>}
              </div>
              <Base.Close aria-label="Close" className="-mr-1.5 grid size-7 place-items-center rounded-md text-subtle transition-colors hover:bg-hover hover:text-fg">
                <XIcon size={15} />
              </Base.Close>
            </div>
            {children && <div className="overflow-y-auto px-5 pb-4">{children}</div>}
            {footer && <div className="flex justify-end gap-2 border-t border-line bg-sunken/50 px-5 py-3 rounded-b-xl">{footer}</div>}
          </Base.Popup>
        </Base.Viewport>
      </Base.Portal>
    </Base.Root>
  )
}

export function ConfirmDialog({
  open,
  onOpenChange,
  title,
  description,
  confirm,
  onConfirm,
  pending,
  error,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  title: ReactNode
  description: ReactNode
  confirm: string
  onConfirm: () => void
  pending?: boolean
  error?: ReactNode
}) {
  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      title={title}
      description={description}
      width="sm"
      footer={
        <>
          <Button onClick={() => onOpenChange(false)}>Cancel</Button>
          <Button variant="danger" pending={pending} onClick={onConfirm}>
            {confirm}
          </Button>
        </>
      }
    >
      {error && <p className="text-[13px] text-danger">{error}</p>}
    </Dialog>
  )
}
