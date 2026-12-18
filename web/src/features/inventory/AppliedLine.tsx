import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { useOutcomeWords } from '@/components/common/ActionResult'
import { Button } from '@/components/ui/button'
import { errorText } from '@/lib/errorText'
import { fmtRelative } from '@/lib/format'
import { useCan } from '@/lib/session'
import { useDeviceAction, type AppliedField } from './api'
import type { IdentityOutcome } from './identityOutcome'
import type { AppliedValue, DeviceDetail } from './types'

/** The words of where an applied value comes from: "from its SNMP description". */
export function useAppliedSource() {
  const { t } = useTranslation('inventory')
  return (v: AppliedValue) => t(`applied.source.${v.text_kind ?? 'other'}`, { defaultValue: t('applied.source.other') })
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
      <span className="[overflow-wrap:anywhere]" title={fmtRelative(v.heard_at)}>
        {v.source === 'recog' ? t('applied.line', { value, source: source(v) }) : t('applied.lineAi', { value })}
      </span>
      <span>
        <Button size="sm" variant="ghost" className="-ml-2" disabled={!can || busy} busy={act.notThis.isPending} busyLabel={t('common:busy.saving')} title={needRole}
          aria-label={t('applied.notThisLabel', { value })} onClick={() => void notThis()}>{t('applied.notThis')}</Button>
      </span>
    </span>
  )
}
