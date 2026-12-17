import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { useMutation } from '@tanstack/react-query'
import { Sparkles } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { api } from '@/lib/api'
import { errorText } from '@/lib/errorText'
import { fmtRelative } from '@/lib/format'
import { kindLabel } from '@/lib/deviceTypes'
import { useCan } from '@/lib/session'
import { follow, type WithOutcome } from '@/lib/outcomeFollow'
import { useDeviceAction } from './api'
import { focusResult, type IdentityOutcome } from './identityOutcome'
import type { DeviceDetail, Suggestion } from './types'

/** What the texts a device said about itself read as (INV-65): "Likely: ..." with where it was heard, for a person to confirm. Nothing
 *  about the device has changed until Confirm, which sends the request the OS and type editors send (PATCH os, kind: the person's
 *  correction, INV-41), so the page cannot tell it from typing; Edit first opens that editor with the value in it; Not this hides it
 *  for this device. The maker and model are shown for context: a person cannot set them, so they have no Confirm. Under 90 %
 *  sure the card says "Possibly". */
export function SuggestionCard({ d, out, onEdit }: { d: DeviceDetail; out: IdentityOutcome; onEdit: (field: 'os' | 'kind', suggested?: string) => void }) {
  if (!d.suggestions.length) return null
  return (
    <div className="mb-3.5 grid gap-2" data-testid="suggestions">
      {d.suggestions.map((s) => <One key={s.id} d={d} s={s} out={out} onEdit={onEdit} />)}
    </div>
  )
}

function One({ d, s, out, onEdit }: { d: DeviceDetail; s: Suggestion; out: IdentityOutcome; onEdit: (field: 'os' | 'kind', suggested?: string) => void }) {
  const { t } = useTranslation('inventory')
  const can = useCan('operator')
  const act = useDeviceAction(d.asset.id)
  const needRole = can ? undefined : t('common:needRole', { role: t('common:role.operator') })
  const path = `/inventory/devices/${encodeURIComponent(d.asset.id)}`
  const facts: { key: string; label: string; value: string }[] = [
    ...(s.os ? [{ key: 'os', label: t('suggestion.field.os'), value: s.os }] : []),
    ...(s.type ? [{ key: 'type', label: t('suggestion.field.type'), value: kindLabel(s.type) }] : []),
    ...(s.vendor ? [{ key: 'vendor', label: t('suggestion.field.vendor'), value: s.vendor }] : []),
    ...(s.model ? [{ key: 'model', label: t('suggestion.field.model'), value: s.model }] : []),
  ]
  // what Confirm sends: only what a person can set, and only what this suggestion offers
  const field = s.os ? 'os' : s.type ? 'kind' : null
  const what = [s.os ? t('suggestion.what.os', { value: s.os }) : '', s.type ? t('suggestion.what.type', { value: kindLabel(s.type) }) : ''].filter(Boolean).join(', ')
  const confirm = useMutation({
    mutationFn: () => out.run({
      field: field ?? 'os', lead: t('suggestion.confirmed', { what }),
      write: () => api.patch<WithOutcome>(path, { ...(s.os ? { os: s.os } : {}), ...(s.type ? { kind: s.type } : {}) }).then(follow),
    }),
    onSuccess: () => focusResult(field ?? 'os'), onError: (e) => toast.error(errorText(e)),
  })
  const dismiss = useMutation({
    mutationFn: () => act.dismissSuggestion.mutateAsync(s.id),
    onSuccess: () => toast.success(t('suggestion.dismissed')), onError: (e) => toast.error(errorText(e)),
  })
  const busy = confirm.isPending || dismiss.isPending
  const sure = s.certainty >= 0.9
  return (
    <section role="group" aria-label={t('suggestion.label')} data-testid={`suggestion-${s.id}`} className="grid gap-2 rounded-md bg-subtle p-3">
      <div className="grid gap-0.5">
        <p className="flex items-center gap-1.5 text-sm font-medium"><Sparkles className="size-4 text-muted" aria-hidden />{t(sure ? 'suggestion.likely' : 'suggestion.possibly')}</p>
        <p className="text-meta text-muted">{t('suggestion.from', { source: t(`suggestion.source.${s.source_kind}`), when: fmtRelative(s.heard_at) })}</p>
      </div>
      <dl className="grid gap-1 text-sm">
        {facts.map((f) => (
          <div key={f.key} className="flex flex-wrap gap-x-2" data-testid={`suggestion-${f.key}`}>
            <dt className="text-muted">{f.label}</dt>
            <dd className="[overflow-wrap:anywhere]">{f.value}</dd>
          </div>
        ))}
      </dl>
      {field ? <p className="text-caption text-muted">{t('suggestion.note', { what })}</p> : <p className="text-caption text-muted">{t('suggestion.noteContext')}</p>}
      <span className="flex flex-wrap gap-2">
        {field ? <Button size="sm" disabled={!can || busy} busy={confirm.isPending} busyLabel={t('common:busy.saving')} title={needRole} onClick={() => confirm.mutate()}>{t('suggestion.confirm')}</Button> : null}
        {field ? <Button size="sm" variant="ghost" disabled={!can || busy} title={needRole} onClick={() => onEdit(field === 'os' ? 'os' : 'kind', s.os)}>{t('suggestion.editFirst')}</Button> : null}
        <Button size="sm" variant="ghost" disabled={!can || busy} busy={dismiss.isPending} busyLabel={t('common:busy.saving')} title={needRole} onClick={() => dismiss.mutate()}>{t('suggestion.notThis')}</Button>
      </span>
    </section>
  )
}
