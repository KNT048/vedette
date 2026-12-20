import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { useOutcomeWords } from '@/components/common/ActionResult'
import { SourceBadge } from '@/components/common/SourceBadge'
import { Button } from '@/components/ui/button'
import { errorText } from '@/lib/errorText'
import { fmtRelative } from '@/lib/format'
import { useCan } from '@/lib/session'
import { useDeviceAction, type AppliedField } from './api'
import type { IdentityOutcome } from './identityOutcome'
import type { TFunction } from 'i18next'
import type { AppliedIdentity, AppliedValue, DeviceDetail } from './types'

/** The words of where an applied value comes from: "from its SNMP description". */
export function useAppliedSource() {
  const { t } = useTranslation('inventory')
  return (v: AppliedValue) => appliedSourceWords(t, v)
}

/** "SNMP description", "mDNS announcement": the kind of text an applied value was read from, in the page's words. */
export const appliedSourceWords = (t: TFunction, v: AppliedValue) => t(`inventory:applied.source.${v.text_kind ?? 'other'}`, { defaultValue: t('inventory:applied.source.other') })

/** The first applied value of a row (maker, model, type), for the words of where it came from. */
export const firstApplied = (a: AppliedIdentity | undefined) => a?.vendor ?? a?.model ?? a?.kind ?? a?.os

/** The muted "not confirmed" after an applied value in a list, "From its <source>" on hover. */
export function NotConfirmed({ v }: { v: AppliedValue }) {
  const { t } = useTranslation('inventory')
  return <span className="whitespace-nowrap text-caption text-faint" title={t('applied.markerTitle', { source: appliedSourceWords(t, v) })}>{t('applied.marker')}</span>
}

/** A value read from the device's LLDP announcement when that announcement is one its own network card vouches for (its OS or model there
 *  has basis "stated"): the device announced it as it announced its model and OS, so it reads as they do ("Announced by the device
 *  (LLDP)"), not as a guess; Not this still withdraws it. Any other applied value says where it was read from, not confirmed. */
function statedFrame(d: DeviceDetail, v: AppliedValue): boolean {
  return v.source === 'recog' && v.text_kind === 'lldp' && (d.asset.os?.basis === 'stated' || d.asset.model?.basis === 'stated')
}

/** A value of the device's identity an applying source gave (INV-67): "<value> · from its <source>, not confirmed", one line, with Not this
 *  (withdrawn at once, a toast with Undo). The row's own Edit opens the field's editor with the value typed in (a person's value
 *  outranks every source). `shown` is the value as the page words it (a type's label). */
export function AppliedLine({ d, field, v, shown, out }: { d: DeviceDetail; field: AppliedField; v: AppliedValue; shown?: string; out: IdentityOutcome }) {
  const { t } = useTranslation('inventory')
  const can = useCan('operator')
  const act = useDeviceAction(d.asset.id)
  const say = useOutcomeWords()
  const source = useAppliedSource()
  const value = shown ?? v.value
  const needRole = can ? undefined : t('common:needRole', { role: t('common:role.operator') })
  const body = { field, source: v.source, value_key: v.value_key }
  const undo = () => act.undoNotThis.mutateAsync(body).then(
    (r) => say.toast(r.outcome, { said: t('applied.back', { value }), device: out.device, here: true, quiet: true }),
    (e) => toast.error(errorText(e)))
  const notThis = () => act.notThis.mutateAsync(body).then(
    (r) => say.toast(r.outcome, { said: t('applied.hidden', { value }), device: out.device, here: true, quiet: true }, { action: { label: t('applied.undo'), onClick: () => void undo() } }),
    (e) => toast.error(errorText(e)))
  const busy = act.notThis.isPending || act.undoNotThis.isPending
  return (
    <span className="grid gap-1" data-testid={`applied-${field}`}>
      {statedFrame(d, v) ? (
        <span className="inline-flex flex-wrap items-center gap-x-2 gap-y-1" title={fmtRelative(v.heard_at)}>
          <span className="[overflow-wrap:anywhere]">{value}</span><SourceBadge source="passive" basis="stated" />
        </span>
      ) : (
        <span className="[overflow-wrap:anywhere]" title={fmtRelative(v.heard_at)}>
          {v.source === 'recog' ? t('applied.line', { value, source: source(v) }) : t('applied.lineAi', { value })}
        </span>
      )}
      <span>
        <Button size="sm" variant="ghost" className="-ml-2" disabled={!can || busy} busy={act.notThis.isPending} busyLabel={t('common:busy.saving')} title={needRole}
          aria-label={t('applied.notThisLabel', { value })} onClick={() => void notThis()}>{t('applied.notThis')}</Button>
      </span>
    </span>
  )
}
