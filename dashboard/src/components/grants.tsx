import { useId } from 'react'
import { type Action, actions, type Grant, isOrgAdminGrant } from '../lib/api'
import { PlusIcon, XIcon } from './icons'
import { Badge, Button, Checkbox, Input, Mono } from './ui'

const actionHelp: Record<Action, string> = {
  read: 'Pull and read metadata',
  write: 'Publish, move tags, yank, deprecate',
  delete: 'Delete versions, tags, and packages',
  admin: 'Everything, plus settings; on all registries, the whole org',
}

export const emptyGrant = (): Grant => ({ registries: '*', packages: '*', actions: ['read'] })

/** Edits a list of grants: registry and package globs and the actions they allow. */
export function GrantsEditor({ value, onChange, registries = [] }: { value: Grant[]; onChange: (grants: Grant[]) => void; registries?: string[] }) {
  const listId = useId()
  const update = (index: number, patch: Partial<Grant>) => onChange(value.map((g, i) => (i === index ? { ...g, ...patch } : g)))
  return (
    <div className="flex flex-col gap-2">
      <datalist id={listId}>
        <option value="*" />
        {registries.map((r) => (
          <option key={r} value={r} />
        ))}
      </datalist>
      {value.map((grant, index) => (
        <fieldset key={index} className="flex flex-col gap-2.5 rounded-md border border-line bg-sunken/60 p-3">
          <legend className="sr-only">Grant {index + 1}</legend>
          <div className="flex items-end gap-2">
            <label className="flex flex-1 flex-col gap-1">
              <span className="text-xs text-muted">Registries</span>
              <Input value={grant.registries} list={listId} onChange={(e) => update(index, { registries: e.target.value })} className="font-mono" spellCheck={false} />
            </label>
            <label className="flex flex-1 flex-col gap-1">
              <span className="text-xs text-muted">Packages</span>
              <Input value={grant.packages} onChange={(e) => update(index, { packages: e.target.value })} className="font-mono" spellCheck={false} />
            </label>
            <button
              type="button"
              aria-label={`Remove grant ${index + 1}`}
              disabled={value.length === 1}
              onClick={() => onChange(value.filter((_, i) => i !== index))}
              className="grid size-8 shrink-0 place-items-center rounded-md text-subtle transition-colors hover:bg-hover hover:text-fg disabled:opacity-30"
            >
              <XIcon size={14} />
            </button>
          </div>
          <div className="flex flex-wrap gap-x-4 gap-y-1.5">
            {actions.map((action) => (
              <Checkbox
                key={action}
                label={action}
                title={actionHelp[action]}
                checked={grant.actions.includes(action)}
                onChange={(e) =>
                  update(index, {
                    actions: e.target.checked ? actions.filter((a) => a === action || grant.actions.includes(a)) : grant.actions.filter((a) => a !== action),
                  })
                }
              />
            ))}
          </div>
          {isOrgAdminGrant(grant) && <p className="text-xs text-warning">Admin on every registry and package administers the whole org.</p>}
        </fieldset>
      ))}
      <div className="flex items-center justify-between">
        <Button size="sm" variant="ghost" onClick={() => onChange([...value, emptyGrant()])}>
          <PlusIcon size={14} />
          Add grant
        </Button>
        <span className="text-xs text-subtle">
          <Mono>*</Mono> matches any run of characters, so <Mono>team-*</Mono> covers <Mono>team-api</Mono>
        </span>
      </div>
    </div>
  )
}

export function grantsError(grants: Grant[]): string | null {
  if (grants.length === 0) return 'Add at least one grant.'
  if (grants.some((g) => !g.registries.trim() || !g.packages.trim())) return 'Every grant needs a registry and package pattern.'
  if (grants.some((g) => g.actions.length === 0)) return 'Every grant needs at least one action.'
  return null
}

export function GrantSummary({ grants }: { grants: Grant[] }) {
  if (grants.some(isOrgAdminGrant)) return <Badge tone="accent">Org admin</Badge>
  return (
    <div className="flex flex-col gap-1">
      {grants.map((g, i) => (
        <div key={i} className="flex items-center gap-2 whitespace-nowrap">
          <Mono className="text-fg">
            {g.registries}
            <span className="text-subtle">/</span>
            {g.packages}
          </Mono>
          <span className="text-xs text-muted">{g.actions.join(', ')}</span>
        </div>
      ))}
    </div>
  )
}
