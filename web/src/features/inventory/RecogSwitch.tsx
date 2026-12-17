import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Switch } from '@/components/ui/switch'
import { api } from '@/lib/api'
import { errorText } from '@/lib/errorText'
import { useCan } from '@/lib/session'
import { useModuleEnabled } from '@/lib/modules'

/** The switch of the device suggestions (INV-65), on Settings → Privacy beside what it says about the texts devices send: off, the box
 *  reads no more of them and the device page shows no suggestion, at once. An admin's; shown only while Devices is on. */
export function RecogSwitch() {
  const { t } = useTranslation('inventory')
  const on = useModuleEnabled('inventory')
  const admin = useCan('admin')
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['inventory', 'recog'], queryFn: () => api.get<{ enabled: boolean }>('/inventory/recog'), enabled: on })
  const save = useMutation({
    mutationFn: (enabled: boolean) => api.put<{ enabled: boolean }>('/inventory/recog', { enabled }),
    onSuccess: () => Promise.all([qc.invalidateQueries({ queryKey: ['inventory', 'recog'] }), qc.invalidateQueries({ queryKey: ['inventory', 'device'] })]),
    onError: (e) => toast.error(errorText(e)),
  })
  if (!on) return null
  if (q.isError) return <p role="alert" className="text-meta text-danger">{t('suggestion.switchError')}</p>
  if (!q.data) return null
  return (
    <div className="flex items-center gap-2 text-sm">
      <Switch id="inventory-recog" checked={q.data.enabled} disabled={!admin} pending={save.isPending} failed={save.isError} title={admin ? undefined : t('common:needRole', { role: t('common:role.admin') })}
        aria-label={t('suggestion.switch')} saved={() => t('common:saved')} onCheckedChange={(v) => save.mutate(v)} />
      <label htmlFor="inventory-recog">{t('suggestion.switch')}</label>
    </div>
  )
}
