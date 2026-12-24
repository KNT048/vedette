import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { Notice } from '@/components/common/PageHeader'
import { useCatalog, useRules } from '@/features/response/api'
import { useModules } from '@/lib/modules'

/** What a connection being deleted is used by: the response actions on it and the rules that run them. Nothing to ask while AI
 *  response is off (its pages are gone with it); a read that fails is said, never shown as unused. */
export function ConnectionUses({ id, onLeave }: { id: string; onLeave: () => void }) {
  const { t } = useTranslation('core')
  const modules = useModules()
  const response = modules.data?.modules.find((m) => m.id === 'response')?.enabled
  if (response === true) return <ResponseUses id={id} onLeave={onLeave} />
  return modules.isError && !modules.data ? <p role="status" className="text-meta text-warn">{t('connections.uses.unknown')}</p> : null
}

/** Whether turning a connection off needs a question first: a response action uses it, or the box cannot say. */
export function useConnectionUsed(): (id: string) => boolean {
  const modules = useModules()
  const response = modules.data?.modules.find((m) => m.id === 'response')?.enabled
  const catalog = useCatalog(response === true)
  return (id) => (modules.data ? response === true && (!catalog.data || catalog.data.items.some((a) => a.connection_id === id)) : true)
}

function ResponseUses({ id, onLeave }: { id: string; onLeave: () => void }) {
  const { t, i18n } = useTranslation('core')
  const catalog = useCatalog()
  const rules = useRules()
  if (!catalog.data) return <p role="status" className={catalog.isError ? 'text-meta text-warn' : 'text-meta text-muted'}>{t(catalog.isError ? 'connections.uses.unknown' : 'connections.uses.checking')}</p>
  const actions = catalog.data.items.filter((a) => a.connection_id === id)
  if (!actions.length) return <p role="status" className="text-meta text-muted">{t('connections.uses.none')}</p>
  const running = (rules.data?.items ?? []).filter((r) => r.actions.some((x) => actions.some((a) => a.id === x.action_id)))
  const list = (names: string[]) => new Intl.ListFormat(i18n.language).format(names)
  const link = 'font-medium text-accent underline underline-offset-4'
  return (
    <Notice tone="warn" role="status" className="mb-0" title={t('connections.uses.title')}>
      <ul className="grid gap-1 [overflow-wrap:anywhere]">
        <li>{t('connections.uses.actions', { count: actions.length, names: list(actions.map((a) => a.name)) })} <Link to="/response?tab=rules&browse=actions#catalog" onClick={onLeave} className={link}>{t('connections.uses.openActions')}</Link></li>
        {running.length ? <li>{t('connections.uses.rules', { count: running.length, names: list(running.map((r) => r.name)) })} <Link to="/response?tab=rules" onClick={onLeave} className={link}>{t('connections.uses.openRules')}</Link></li> : null}
        {rules.isError && !rules.data ? <li>{t('connections.uses.rulesUnknown')}</li> : null}
      </ul>
    </Notice>
  )
}
