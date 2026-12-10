import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Notice } from '@/components/common/PageHeader'
import { InfoTip } from '@/components/common/InfoTip'
import { Switch } from '@/components/ui/switch'
import { useCan } from '@/lib/session'
import { useAskConnections, useSetAskConnection } from './api'
import { ActionError } from './parts'
import { errorText } from '@/lib/errorText'

/** S-AI-5: a read tool of a connection gets the arguments the AI writes, and the AI reads text it did not write (device names, logs,
 *  pages). A connection inside the network is always usable in Ask; one outside it only after an administrator allows it here. Drawn
 *  inside "Where your data goes" of Settings, AI; nothing while there is no such connection. */
export function AskConnectionsSection() {
  const { t } = useTranslation('ai')
  const admin = useCan('admin')
  const list = useAskConnections(admin)
  const set = useSetAskConnection()
  const v = list.data
  if (!admin || !v || v.items.length === 0) return null
  return (
    <div role="group" aria-labelledby="ask-conn-title" className="grid gap-2.5 border-t border-rule pt-4">
      <div className="grid gap-0.5">
        <div className="flex items-center gap-1">
          <h3 id="ask-conn-title" className="text-sm font-medium">{t('settings.askConn.title')}</h3>
          <InfoTip topic={t('settings.askConn.title')}><p>{t('settings.askConn.intro')}</p><p>{t('settings.askConn.info')}</p></InfoTip>
        </div>
        <p className="text-meta text-muted">{t('settings.askConn.line')}</p>
      </div>
      {v.notice ? <Notice tone="warn" role="status" className="mb-0" title={t('settings.askConn.notice')} /> : null}
      {v.items.map((c) => (
        <div key={c.id} className="flex items-start gap-3">
          <Switch id={`ask-conn-${c.id}`} checked={c.allowed} pending={set.isPending && set.variables?.id === c.id} failed={set.isError && set.variables?.id === c.id} className="mt-0.5"
            saved={() => t('settings.saved')}
            onCheckedChange={(allowed) => set.mutate({ id: c.id, allowed }, { onError: (e) => toast.error(errorText(e)) })} />
          <div className="grid gap-0.5">
            <label htmlFor={`ask-conn-${c.id}`} className="text-sm font-medium">{t('settings.askConn.switch', { name: c.name })}</label>
            <p className="text-meta text-muted break-all">{c.address}</p>
          </div>
        </div>
      ))}
      {set.error ? <ActionError error={set.error} /> : null}
    </div>
  )
}
