import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Switch } from '@/components/ui/switch'
import { api } from '@/lib/api'
import { errorText } from '@/lib/errorText'
import { useCan } from '@/lib/session'
import { useModuleEnabled } from '@/lib/modules'
import { Button } from '@/components/ui/button'
import { useIdentityGates, useResetIdentityGate } from './api'

/** The switch of Recog (INV-65, INV-67), on Settings → Privacy beside what it says about the texts devices send: off, the box reads no
 *  more of them, the device page shows no suggestion and every value Recog applied is withdrawn, at once; on applies them again. Under
 *  it, each field people turned back into suggestions, with Reset for an admin. An admin's; shown only while Devices is on. */
export function RecogSwitch() {
  const { t } = useTranslation('inventory')
  const on = useModuleEnabled('inventory')
  const admin = useCan('admin')
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['inventory', 'recog'], queryFn: () => api.get<{ enabled: boolean }>('/inventory/recog'), enabled: on })
  const save = useMutation({
    mutationFn: (enabled: boolean) => api.put<{ enabled: boolean }>('/inventory/recog', { enabled }),
    onSuccess: () => Promise.all([qc.invalidateQueries({ queryKey: ['inventory', 'recog'] }), qc.invalidateQueries({ queryKey: ['inventory'] })]),
    onError: (e) => toast.error(errorText(e)),
  })
  if (!on) return null
  if (q.isError) return <p role="alert" className="text-meta text-danger">{t('suggestion.switchError')}</p>
  if (!q.data) return null
  return (
    <div className="mb-6 grid gap-1.5" id="recog">
      <h3 className="text-sm font-medium">{t('suggestion.switch')}</h3>
      <div className="flex items-center gap-2 text-sm">
        <Switch id="inventory-recog" checked={q.data.enabled} disabled={!admin} pending={save.isPending} failed={save.isError} title={admin ? undefined : t('common:needRole', { role: t('common:role.admin') })}
          aria-label={t('suggestion.switch')} saved={() => t('common:saved')} onCheckedChange={(v) => save.mutate(v)} />
        <span className="text-meta text-muted">{t('suggestion.switchNote')}</span>
      </div>
      {q.data.enabled ? <Demoted admin={admin} /> : null}
    </div>
  )
}

/** The fields of Recog people turned back into suggestions ("Not this" of 3 or more of its values, and 5 % of them, in 30 days):
 *  one short line each, with Reset for an admin. Nothing when every field applies. */
function Demoted({ admin }: { admin: boolean }) {
  const { t } = useTranslation('inventory')
  const q = useIdentityGates()
  const reset = useResetIdentityGate()
  if (q.isError) return <p role="alert" className="text-meta text-danger">{t('applied.gate.error')}</p>
  const list = (q.data?.items ?? []).filter((g) => g.source === 'recog' && g.demoted)
  if (!list.length) return null
  return (
    <ul className="grid gap-1" data-testid="recog-demoted">
      {list.map((g) => {
        const field = t(`applied.gate.field.${g.field}`)
        return (
          <li key={g.field} className="flex flex-wrap items-center gap-x-2 text-meta">
            <span>{t('applied.gate.demoted', { field, rejected: g.rejected, applied: g.applied })}</span>
            {admin ? <Button size="sm" variant="ghost" busy={reset.isPending && reset.variables?.field === g.field} busyLabel={t('common:busy.saving')} disabled={reset.isPending}
              aria-label={t('applied.gate.resetLabel', { field })}
              onClick={() => reset.mutate(g, { onSuccess: () => toast.success(t('applied.gate.resetDone', { field })), onError: (e) => toast.error(errorText(e)) })}>{t('applied.gate.reset')}</Button> : null}
          </li>
        )
      })}
    </ul>
  )
}
