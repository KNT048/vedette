import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { useMutation } from '@tanstack/react-query'
import { Sparkles } from 'lucide-react'
import { useOutcomeWords } from '@/components/common/ActionResult'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { api } from '@/lib/api'
import { errorText } from '@/lib/errorText'
import { fmtRelative } from '@/lib/format'
import { kindLabel } from '@/lib/deviceTypes'
import { useCan } from '@/lib/session'
import { follow, type WithOutcome } from '@/lib/outcomeFollow'
import { useDeviceAction } from './api'
import { focusResult, type IdentityOutcome } from './identityOutcome'
import type { DeviceDetail, Suggestion } from './types'

type Field = 'vendor' | 'model' | 'os' | 'type' | 'family'
type Edit = 'os' | 'kind' | 'vendor' | 'model'

// the system without a trailing word that looks like a version ("Cisco IOS 15.0(2)SE11" -> "Cisco IOS"; "Windows 10" stays): what Not this
// of a system hides, the same cut the box makes (ValueKey)
const versionWord = /^[0-9]+(?:[.\-_(]\S*|[A-Za-z]\S*)$/
export function osName(os: string): string {
  const i = os.trimEnd().lastIndexOf(' ')
  return i > 0 && versionWord.test(os.slice(i + 1).trim()) ? os.slice(0, i).trim() : os
}

/** What the texts a device said about itself read as (INV-65): "Likely: ..." with where it was heard, for a person to confirm. Nothing
 *  about the device has changed until Confirm, which sends the request the editors send (PATCH vendor, model, os, kind: the person's
 *  own statement, INV-41 and INV-66), so the page cannot tell it from typing. Each field has its own tick: a right system never drags a
 *  wrong type along. A system without a version ("Linux") is shown as information only: saved as the person's OS it would stand for
 *  what the device itself states later. Edit first opens the editor of the first field with the value typed in; Not this hides the
 *  card for this device, and a system named with a version it hides in any version (the card says so); Wrong version, offered only
 *  where the system has a version, opens the OS editor instead, so a person who only meant the version types the right one, which
 *  wins over every source. Under 90 % sure the card says "Possibly". The kind of system a device's web requests name (webua) is
 *  said as "Seems to run ...": information only, with no Confirm and no Edit first. */
export function SuggestionCard({ d, out, onEdit }: { d: DeviceDetail; out: IdentityOutcome; onEdit: (field: Edit, suggested?: string) => void }) {
  if (!d.suggestions.length) return null
  return (
    <div className="mb-3.5 grid gap-2" data-testid="suggestions">
      {d.suggestions.map((s) => <One key={s.id} d={d} s={s} out={out} onEdit={onEdit} />)}
    </div>
  )
}

function One({ d, s, out, onEdit }: { d: DeviceDetail; s: Suggestion; out: IdentityOutcome; onEdit: (field: Edit, suggested?: string) => void }) {
  const { t } = useTranslation('inventory')
  const can = useCan('operator')
  const act = useDeviceAction(d.asset.id)
  const say = useOutcomeWords()
  const needRole = can ? undefined : t('common:needRole', { role: t('common:role.operator') })
  const path = `/inventory/devices/${encodeURIComponent(d.asset.id)}`
  // the kind of system a device's web requests name is information only: one card can carry several systems, and a family typed as
  // the person's OS would stand for what the device itself states later
  const fromWeb = s.source_kind === 'webua'
  const facts: { key: Field; label: string; value: string; confirmable: boolean }[] = fromWeb ? [] : [
    ...(s.os ? [{ key: 'os' as const, label: t('suggestion.field.os'), value: s.os, confirmable: !!s.os_confirmable }] : []),
    ...(s.vendor ? [{ key: 'vendor' as const, label: t('suggestion.field.vendor'), value: s.vendor, confirmable: true }] : []),
    ...(s.model ? [{ key: 'model' as const, label: t('suggestion.field.model'), value: s.model, confirmable: true }] : []),
    ...(s.type ? [{ key: 'type' as const, label: t('suggestion.field.type'), value: kindLabel(s.type), confirmable: true }] : []),
    // the product line is information: it has no tick, and Confirm never sends it
    ...(s.family ? [{ key: 'family' as const, label: t('suggestion.field.family'), value: s.family, confirmable: false }] : []),
  ]
  const [off, setOff] = useState<Field[]>([]) // the fields the person unticked
  const chosen = facts.filter((f) => f.confirmable && !off.includes(f.key))
  const what = chosen.map((f) => t(`suggestion.what.${f.key}`, { value: f.value })).join(', ')
  const first = chosen[0]?.key
  const resultField = first === 'type' ? 'kind' : first ?? 'os'
  const confirm = useMutation({
    mutationFn: () => out.run({
      field: resultField, lead: t('suggestion.confirmed', { what }),
      write: () => api.patch<WithOutcome>(path, {
        ...(chosen.some((f) => f.key === 'os') ? { os: s.os } : {}), ...(chosen.some((f) => f.key === 'type') ? { kind: s.type } : {}),
        ...(chosen.some((f) => f.key === 'vendor') ? { vendor: s.vendor } : {}), ...(chosen.some((f) => f.key === 'model') ? { model: s.model } : {}),
      }).then(follow),
    }),
    onSuccess: () => focusResult(resultField), onError: (e) => toast.error(errorText(e)),
  })
  const dismiss = useMutation({
    mutationFn: () => act.dismissSuggestion.mutateAsync(s.id),
    onSuccess: (r) => say.toast(r.outcome, { said: s.os && !fromWeb && osName(s.os) !== s.os ? t('suggestion.dismissedAnyVersion', { name: osName(s.os) }) : t('suggestion.dismissed'), device: out.device, here: true, quiet: true }),
    onError: (e) => toast.error(errorText(e)),
  })
  const busy = confirm.isPending || dismiss.isPending
  const sure = s.certainty >= 0.9
  const editField = (f: Field): Edit => (f === 'type' ? 'kind' : f === 'family' ? 'model' : f)
  const editable = chosen[0] ?? facts.find((f) => f.confirmable)
  const hasInfoOnly = facts.some((f) => !f.confirmable && f.key === 'os')
  // a person's Not this of a system named with a version covers every version of it (INV-67); one who only meant the version edits
  // the OS instead, which a system without a version ("Linux") has nothing to correct in
  const osShown = !fromWeb && facts.some((f) => f.key === 'os')
  const anyVersion = osShown && !!s.os && osName(s.os) !== s.os
  const id = `suggestion-${s.id}`
  return (
    <section role="group" aria-label={t('suggestion.label')} data-testid={id} className="grid gap-2 rounded-md bg-subtle p-3">
      <div className="grid gap-0.5">
        <p className="flex items-center gap-1.5 text-sm font-medium"><Sparkles className="size-4 text-muted" aria-hidden />
          {fromWeb ? t('suggestion.seemsToRun', { os: s.os, source: t('suggestion.source.webua') }) : t(sure ? 'suggestion.likely' : 'suggestion.possibly')}</p>
        <p className="text-meta text-muted">{fromWeb ? t('suggestion.heard', { when: fmtRelative(s.heard_at) })
          : t('suggestion.from', { source: t(`suggestion.source.${s.source_kind}`), when: fmtRelative(s.heard_at) })}</p>
      </div>
      {facts.length ? (
        <ul className="grid gap-1 text-sm">
          {facts.map((f) => (
            <li key={f.key} className="flex flex-wrap items-center gap-x-2" data-testid={`suggestion-${f.key}`}>
              {f.confirmable ? (
                <Checkbox id={`${id}-${f.key}`} checked={!off.includes(f.key)} disabled={!can || busy} aria-label={t('suggestion.tick', { field: f.label })}
                  onCheckedChange={(v) => setOff((o) => (v ? o.filter((x) => x !== f.key) : [...o, f.key]))} />
              ) : null}
              <span className="text-muted">{f.label}</span>
              <span className="[overflow-wrap:anywhere]">{f.value}</span>
            </li>
          ))}
        </ul>
      ) : null}
      {fromWeb ? <p className="text-caption text-muted">{t('suggestion.webuaNote')}</p>
        : chosen.length ? <p className="text-caption text-muted">{t('suggestion.note', { what })}</p> : <p className="text-caption text-muted">{t('suggestion.noteContext')}</p>}
      {hasInfoOnly ? <p className="text-caption text-muted">{t('suggestion.familyOnly')}</p> : null}
      {osShown ? <p className="text-caption text-muted" data-testid="suggestion-any-version">{anyVersion ? t('suggestion.anyVersion', { name: osName(s.os!) }) : t('suggestion.hidesCard', { os: s.os })}</p> : null}
      <span className="flex flex-wrap gap-2">
        {facts.some((f) => f.confirmable) ? <Button size="sm" disabled={!can || busy || !chosen.length} busy={confirm.isPending} busyLabel={t('common:busy.saving')} title={needRole} onClick={() => confirm.mutate()}>{t('suggestion.confirm')}</Button> : null}
        {editable ? <Button size="sm" variant="ghost" disabled={!can} title={needRole} onClick={() => onEdit(editField(editable.key), editable.key === 'type' ? s.type : editable.key === 'os' ? s.os : editable.key === 'vendor' ? s.vendor : s.model)}>{t('suggestion.editFirst')}</Button> : null}
        {osShown && s.os_confirmable ? <Button size="sm" variant="ghost" /* busy-guard: Wrong version only opens the editor; Not this (busy) is the button that calls the server */ disabled={!can || busy} title={needRole ?? t('suggestion.wrongVersionHint')} onClick={() => onEdit('os', s.os)}>{t('suggestion.wrongVersion')}</Button> : null}
        <Button size="sm" variant="ghost" disabled={!can || busy} busy={dismiss.isPending} busyLabel={t('common:busy.saving')} title={needRole} onClick={() => dismiss.mutate()}>{t('suggestion.notThis')}</Button>
      </span>
    </section>
  )
}
