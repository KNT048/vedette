import type { ReactNode } from 'react'
import { Link, useParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import { PageHeader, Section } from '@/components/common/PageHeader'
import { Breadcrumbs } from '@/components/common/Breadcrumbs'
import { Card } from '@/components/common/Card'
import { QueryState, RequireModule } from '@/components/common/States'
import { SeverityChip } from '@/components/common/status'
import { fmtDateTime } from '@/lib/format'
import { useCan } from '@/lib/session'
import { notOffered } from '@/lib/v1'
import { AskAboutLink } from '@/features/ai/AskAboutLink'
import { useIncident } from './api'
import { Facts, HandleActions, IncidentSections, handledText, useKindLabel } from './incidentParts'
import { IncidentStatusChip } from './shared'
import { useNewChannel } from './NewChannel'

/** The incident's own page (the drawer, expanded): the same sections, with the facts on the side. */
function Content() {
  const { t } = useTranslation('notify')
  const { id = '' } = useParams()
  const q = useIncident(id)
  const admin = useCan('admin') // the fix links open Settings, Alert channels: an admin's page
  const newChannel = useNewChannel()
  const kind = useKindLabel()
  const respond = !notOffered('response') // Respond starts a new action: none while this build does not offer the response module
  // docs/UI.md §3: the parent above the title, also while the incident loads or is missing, so the way back is always there.
  const crumbs = [{ label: t('common:shell.incidents'), to: '/incidents' }]
  const Part = ({ id: sid, title, children }: { id: string; title: string; children: ReactNode }) => <Section id={sid} title={title}><Card>{children}</Card></Section>
  return (
    <>
      {q.data ? null : <Breadcrumbs items={crumbs} />}
      <QueryState query={q}>
        {(d) => {
          const a = d.incident
          const handled = handledText(t, a)
          return (
            <>
              <PageHeader breadcrumbs={crumbs} title={a.title} stories={['S-ALERT-3']}
                lead={<><SeverityChip severity={a.severity} /><IncidentStatusChip status={a.status} /><span>{kind(a)}</span></>}
                actions={<><AskAboutLink kind="incident" id={a.id} /><HandleActions a={a} respond={respond} /></>} />
              <div className="grid gap-x-8 lg:grid-cols-[minmax(0,1fr)_340px]">
                <div className="min-w-0"><IncidentSections d={d} admin={admin} facts={false} onSetupChannel={newChannel.button(t('incidents.setupChannels'))} Part={Part} /></div>
                <aside className="min-w-0 lg:order-none order-first">
                  <Section id="facts" title={t('detail.details')}>
                    <Card>
                      <Facts items={[
                        { label: t('detail.devices'), value: a.devices.length ? <span className="flex flex-wrap gap-x-3">{a.devices.map((x) => <Link key={x.id} to={`/devices/${x.id}`} className="link">{x.name}</Link>)}</span> : '–' },
                        { label: t('detail.firstSeen'), value: fmtDateTime(a.first_seen) },
                        ...(a.last_seen !== a.first_seen ? [{ label: t('detail.lastSeen'), value: fmtDateTime(a.last_seen) }] : []),
                        { label: t('detail.count'), value: <span className="tabular-nums">{t('incidents.times', { count: a.count })}</span> },
                        ...(handled ? [{ label: t('detail.handled'), value: handled }] : []),
                      ]} />
                    </Card>
                  </Section>
                </aside>
              </div>
            </>
          )
        }}
      </QueryState>
      {newChannel.dialogs}
    </>
  )
}

export default function IncidentDetailPage() {
  return <RequireModule module="notify" page><Content /></RequireModule>
}
