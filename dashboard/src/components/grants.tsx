import { PlusIcon, XIcon } from 'lucide-react'
import { useId } from 'react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { type Action, actions, type Grant, isOrgAdminGrant } from '@/lib/api'
import { Mono } from './copy'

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
        <fieldset key={index} className="flex flex-col gap-3 rounded-lg border bg-muted/40 p-3">
          <legend className="sr-only">Grant {index + 1}</legend>
          <div className="flex items-end gap-2">
            <Label className="flex flex-1 flex-col items-stretch gap-1.5 font-normal">
              <span className="text-xs text-muted-foreground">Registries</span>
              <Input value={grant.registries} list={listId} onChange={(e) => update(index, { registries: e.target.value })} className="bg-card font-mono" spellCheck={false} />
            </Label>
            <Label className="flex flex-1 flex-col items-stretch gap-1.5 font-normal">
              <span className="text-xs text-muted-foreground">Packages</span>
              <Input value={grant.packages} onChange={(e) => update(index, { packages: e.target.value })} className="bg-card font-mono" spellCheck={false} />
            </Label>
            <Button
              variant="ghost"
              size="icon"
              aria-label={`Remove grant ${index + 1}`}
              disabled={value.length === 1}
              onClick={() => onChange(value.filter((_, i) => i !== index))}
              className="text-muted-foreground"
            >
              <XIcon />
            </Button>
          </div>
          <div className="flex flex-wrap gap-x-5 gap-y-2">
            {actions.map((action) => (
              <Label key={action} title={actionHelp[action]} className="font-normal">
                <Checkbox
                  checked={grant.actions.includes(action)}
                  onCheckedChange={(checked) =>
                    update(index, {
                      actions: checked ? actions.filter((a) => a === action || grant.actions.includes(a)) : grant.actions.filter((a) => a !== action),
                    })
                  }
                />
                {action}
              </Label>
            ))}
          </div>
          {isOrgAdminGrant(grant) && <p className="text-xs text-warning">Admin on every registry and package administers the whole org.</p>}
        </fieldset>
      ))}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Button size="sm" variant="ghost" onClick={() => onChange([...value, emptyGrant()])}>
          <PlusIcon />
          Add grant
        </Button>
        <span className="text-xs text-muted-foreground">
          <Mono className="text-xs">*</Mono> matches any run of characters, so <Mono className="text-xs">team-*</Mono> covers <Mono className="text-xs">team-api</Mono>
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
  if (grants.some(isOrgAdminGrant)) return <Badge variant="info">Org admin</Badge>
  return (
    <div className="flex flex-col gap-1">
      {grants.map((g, i) => (
        <div key={i} className="flex items-center gap-2 whitespace-nowrap">
          <Mono>
            {g.registries}
            <span className="text-subtle">/</span>
            {g.packages}
          </Mono>
          <span className="text-xs text-muted-foreground">{g.actions.join(', ')}</span>
        </div>
      ))}
    </div>
  )
}
