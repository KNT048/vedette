import { useId, useState } from 'react'
import { Link, useSearchParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import { ListRow, ListToolbar, RowList } from '@/components/common/ListParts'
import { Section } from '@/components/common/PageHeader'
import { EmptyState, ErrorState, Loading } from '@/components/common/States'
import { Segmented } from '@/components/ui/segmented'
import { Button } from '@/components/ui/button'
import { Select } from '@/components/ui/input'
import { useActions, usePlans } from './api'
import { PlanView } from './parts'
import { RequestCard } from './RequestCard'
import { AiSetup, InboxWhy, useSetupDone } from './AiSetup'
import type { ActionRequest, Plan } from './types'
import { useFrozen } from './frozen'

/** One AI plan for a critical finding, folded to its finding, device and steps; opened, the plan itself (S-RESP-1). */
function PlanRow({ plan }: { plan: Plan }) {
  const { t } = useTranslation('response')
  const [open, setOpen] = useState(false)
  const id = useId()
  const asks = plan.steps.filter((s) => s.proposal).length
  return (
    <ListRow toggle={{ open, onToggle: () => setOpen((v) => !v), label: t('plans.openOne', { cve: plan.cve, device: plan.asset_name }), controls: id }}
      title={plan.cve} to={`/findings/${plan.finding_id}`} sub={<Link className="link" to={`/devices/${plan.asset_id}`}>{plan.asset_name}</Link>}
      meta={[[t('plans.steps', { count: plan.steps.length }), asks ? t('plans.asks', { count: asks }) : null].filter(Boolean).join(' · ')]}>
      {open ? <div id={id}><PlanView plan={plan} /></div> : null}
    </ListRow>
  )
}

function Plans() {
  const { t } = useTranslation('response')
  const plans = usePlans()
  if (plans.isPending) return <Loading />
  if (plans.error) return <ErrorState error={plans.error} onRetry={() => void plans.refetch()} />
  const { items, ai_available } = plans.data
  return (
    <Section title={t('plans.title')} description={t('plans.description')} info={t('plans.descriptionInfo')} stories={['S-RESP-1']}>
      {items.length ? (
        <RowList boxed label={t('plans.title')}>{items.map((p) => <PlanRow key={p.id} plan={p} />)}</RowList>
      ) : (
        <EmptyState title={ai_available ? t('plans.empty') : t('plans.noAi')}>{ai_available ? t('plans.emptyBody') : <>{t('plans.noAiBody')} <Link className="text-accent underline underline-offset-4" to="/settings/ai#ai-routing">{t('plans.toAi')}</Link></>}</EmptyState>
      )}
    </Section>
  )
}

type Risk = ActionRequest['risk']

/** The inbox (item 20): requests from the AI, rules and people, waiting first. With nothing waiting it shows the guided "Let the AI
 * propose actions" setup and why the AI proposed nothing; with requests waiting the setup folds into one line until its required steps are done. */
export function RequestsTab() {
  const { t } = useTranslation('response')
  const actions = useActions()
  const setupDone = useSetupDone()
  const frozen = useFrozen() // No guided setup for what this build does not offer
  // ?view=history: where the turn-off dialog sends you to roll back first; followed when it changes on a mounted tab (N-L2)
  const urlView = useSearchParams()[0].get('view')
  const [view, setView] = useState<'pending' | 'history'>(urlView === 'history' ? 'history' : 'pending')
  const [seenView, setSeenView] = useState(urlView)
  if (urlView !== seenView) { setSeenView(urlView); if (urlView === 'history') setView('history') }
  const [src, setSrc] = useState<'all' | 'ai' | 'rule' | 'person'>('all')
  const [risk, setRisk] = useState<'all' | Risk>('all')
  if (actions.isPending) return <Loading />
  if (actions.error) return <ErrorState error={actions.error} onRetry={() => void actions.refetch()} />
  const items = actions.data.items.filter((a) => (src === 'all' || a.source === src) && (risk === 'all' || a.risk === risk) && (view === 'pending') === (a.status === 'pending'))
  const pending = actions.data.items.filter((a) => a.status === 'pending').length
  const filtered = src !== 'all' || risk !== 'all'
  return (
    <div className="grid gap-2">
      {pending && setupDone === false && !frozen ? <AiSetup compact /> : null}
      <Section id="requests" label={t('requests.title')} description={t('requests.description')} info={t('requests.descriptionInfo')} stories={['S-RESP-2', 'S-RESP-3']}>
        <ListToolbar className="mb-3">
          <Segmented label={t('requests.view')} value={view} onChange={setView} options={[{ value: 'pending', label: t('requests.pending', { count: pending }) }, { value: 'history', label: t('requests.history') }]} />
          <Select className="w-full sm:w-40" aria-label={t('requests.source')} value={src} onChange={(e) => setSrc(e.target.value as typeof src)}>
            <option value="all">{t('requests.anySource')}</option><option value="ai">{t('requests.ai')}</option><option value="rule">{t('requests.rules')}</option><option value="person">{t('requests.people')}</option>
          </Select>
          <Select className="w-full sm:w-36" aria-label={t('requests.risk')} value={risk} onChange={(e) => setRisk(e.target.value as typeof risk)}>
            <option value="all">{t('requests.anyRisk')}</option>{(['high', 'medium', 'low'] as const).map((r) => <option key={r} value={r}>{t(`catalog.risks.${r}`)}</option>)}
          </Select>
        </ListToolbar>
        {items.length ? <div className="grid gap-4">{items.map((a) => <RequestCard key={a.id} a={a} />)}</div>
          // UI.md §6: a filter that finds nothing is text only, with the way back to every request
          : filtered ? (
            <p role="status" className="flex flex-wrap items-center justify-center gap-x-2 rounded-md border border-rule bg-surface px-4 py-6 text-center text-sm text-muted">
              {t('requests.emptyFiltered')}
              <Button size="sm" variant="link" onClick={() => { setSrc('all'); setRisk('all') }}>{t('common:table.clearFilters')}</Button>
            </p>
          ) : <EmptyState title={view === 'pending' ? t('requests.emptyPending') : t('requests.empty')}>{t('requests.emptyBody')}</EmptyState>}
      </Section>
      {!pending ? <>{frozen ? null : <AiSetup />}<InboxWhy /></> : null}
      <Plans />
    </div>
  )
}
