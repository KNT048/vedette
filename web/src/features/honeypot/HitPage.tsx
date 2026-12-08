import { useParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import { PageHeader, Section } from '@/components/common/PageHeader'
import { Breadcrumbs, type Crumb } from '@/components/common/Breadcrumbs'
import { Card } from '@/components/common/Card'
import { DrawerFacts } from '@/components/common/Drawer'
import { ErrorState, Loading, RequireModule } from '@/components/common/States'
import { CodeBlock } from '@/components/common/CodeBlock'
import { Tag } from '@/components/common/Tag'
import { notOffered } from '@/lib/v1'
import { useHit } from './api'
import { HitEvents, HitNext, RespondLink, useHitFacts, useHitTitle } from './hitParts'
import type { HitDetail } from './types'

/** One trap hit in full (its drawer, expanded). */
export default function HitPage() {
  const { t } = useTranslation('honeypot')
  const { id = '' } = useParams()
  const hit = useHit(id)
  const respond = !notOffered('response') // Respond starts a new action: none while this build does not offer the response module
  // UI.md §3: the parent above the title, also while the hit loads or fails, so the way back is always there.
  const crumbs = [{ label: t('common:shell.honeypot'), to: '/honeypot?tab=hits' }]
  return (
    <RequireModule module="honeypot" page>
      {hit.error ? <><Breadcrumbs items={crumbs} /><ErrorState error={hit.error} onRetry={() => void hit.refetch()} /></>
        : hit.isPending ? <><Breadcrumbs items={crumbs} /><Loading /></>
        : <HitBody h={hit.data} crumbs={crumbs} respond={respond} />}
    </RequireModule>
  )
}

function HitBody({ h, crumbs, respond }: { h: HitDetail; crumbs: Crumb[]; respond: boolean }) {
  const { t } = useTranslation('honeypot')
  const title = useHitTitle()
  const facts = useHitFacts()
  return (
    <>
      <PageHeader breadcrumbs={crumbs} stories={['S-HP-1', 'S-HP-2']} title={title(h)}
        lead={h.is_test ? <Tag>{t('hits.test')}</Tag> : <span>{t(`hit.meta_${h.kind}`, { ip: h.trap_ip })}</span>} />
      <div className="grid gap-x-8 lg:grid-cols-[minmax(0,1fr)_380px]">
        <div className="min-w-0">
          {h.is_test ? null : (
            // Respond is the next step done in the response module: it sits with the steps, not in the header
            <Section id="next" title={t('hit.next')} actions={respond ? <RespondLink h={h} /> : undefined}><Card><HitNext h={h} /></Card></Section>
          )}
          <Section id="session" title={t('hit.session')} description={t('hit.sessionHint')}><CodeBlock code={h.excerpt} label={t('hit.sessionLabel')} /></Section>
          <Section id="events" title={t('hit.events', { minutes: h.window_minutes })} description={t('hit.eventsHint')} info={t('hit.eventsHintInfo')}><HitEvents h={h} /></Section>
        </div>
        <Section id="facts" title={t('hit.facts')}><Card><DrawerFacts items={facts(h)} /></Card></Section>
      </div>
    </>
  )
}
