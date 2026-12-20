import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { useMutation } from '@tanstack/react-query'
import { Button } from '@/components/ui/button'
import { fmtRelative } from '@/lib/format'
import { kindLabel } from '@/lib/deviceTypes'
import { useCan } from '@/lib/session'
import { useDeviceAction } from './api'
import type { DetectedField, DeviceDetail } from './types'
import { focusResult, type IdentityOutcome } from './identityOutcome'
import { useOutcomeWords } from '@/components/common/ActionResult'
import { nameOf } from './nameOf'
import { errorText } from '@/lib/errorText'

/** A trusted source (agent, SNMP, the device's own statement) reads another value than the one a person entered (INV-47). The
 *  entered value still wins; this small notice, shown next to the field it concerns, lets the person use the detected value or
 *  keep their own. Nothing here when the field has no difference. Use detected says what the box answered the match in the request
 *  did to the findings: under the field with `out` (the device page's identity block), else in a toast; a host name only feeds the
 *  findings' wording, so a match that changed nothing is not mentioned for it. */
export function DetectedNotice({ d, field, out }: { d: DeviceDetail; field: DetectedField; out?: IdentityOutcome }) {
  const { t } = useTranslation('inventory')
  const can = useCan('operator')
  const act = useDeviceAction(d.asset.id)
  const say = useOutcomeWords()
  const diff = d.detected_differs.find((x) => x.field === field)
  const text = (v: string) => (field === 'kind' ? kindLabel(v) : v)
  const needRole = can ? undefined : t('common:needRole', { role: t('common:role.operator') })
  const input = { field, detected: diff?.detected ?? '' }
  const used = diff ? t('detectedNotice.used', { field: t(`detectedNotice.field.${field}`), value: text(diff.detected) }) : ''
  const use = useMutation({
    mutationFn: async (): Promise<unknown> => out
      ? out.run({ field, lead: used, write: () => act.useDetected.mutateAsync(input) })
      : act.useDetected.mutateAsync(input).then((r) => say.toast(r.outcome, { said: used, device: { id: d.asset.id, name: nameOf(d.asset, kindLabel(d.asset.kind)) }, here: true, quiet: field === 'hostname' })),
    onSuccess: () => { if (out) focusResult(field) }, onError: (e) => toast.error(errorText(e)),
  })
  const keep = useMutation({
    mutationFn: async (): Promise<unknown> => out
      ? out.run({ field, lead: t('detectedNotice.kept'), write: () => act.keepEntered.mutateAsync(input) })
      : act.keepEntered.mutateAsync(input).then(() => { toast.success(t('detectedNotice.kept')) }),
    onSuccess: () => { if (out) focusResult(field) }, onError: (e) => toast.error(errorText(e)),
  })
  if (!diff) return null
  const source = diff.basis === 'stated' ? t('detectedNotice.source.stated') : t(`detectedNotice.source.${diff.source}`, { defaultValue: t(`common:source.${diff.source}`).toLowerCase() })
  const busy = use.isPending || keep.isPending
  return (
    <div role="group" aria-label={t('detectedNotice.label', { field: t(`detectedNotice.field.${field}`) })} data-testid={`detected-${field}`} className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1">
      <span className="text-meta text-muted [overflow-wrap:anywhere]">
        {t('detectedNotice.text', { field: t(`detectedNotice.field.${field}`), value: text(diff.detected), source, when: fmtRelative(diff.seen_at) })}
      </span>
      <span className="flex flex-wrap gap-2">
        <Button size="sm" disabled={!can || busy} busy={use.isPending} busyLabel={t('common:busy.saving')} title={needRole}
          onClick={() => use.mutate()}>{t('detectedNotice.use')}</Button>
        <Button size="sm" variant="ghost" disabled={!can || busy} busy={keep.isPending} busyLabel={t('common:busy.saving')} title={needRole}
          onClick={() => keep.mutate()}>{t('detectedNotice.keep')}</Button>
      </span>
    </div>
  )
}
