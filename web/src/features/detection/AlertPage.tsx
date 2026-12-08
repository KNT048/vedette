import { useParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import { PageHeader, Section } from '@/components/common/PageHeader'
import { Card } from '@/components/common/Card'
import { DrawerFacts } from '@/components/common/Drawer'
import { Breadcrumbs } from '@/components/common/Breadcrumbs'
import { ErrorState, Loading } from '@/components/common/States'
import { SeverityChip } from '@/components/common/status'
import { fmtDateTime } from '@/lib/format'
import { useAlert } from './api'
import { AlertCves, AlertHandling, alertFacts } from './alertParts'
import type { Alert } from './types'

/** One intrusion alert in full (its drawer, expanded): handling and CVEs, the facts on the side. */
export default function AlertPage() {
  const { t } = useTranslation('detection')
  const { id = '' } = useParams()
  const alert = useAlert(id)
  const crumbs = [{ label: t('common:shell.detection'), to: '/detection' }]
  if (alert.error) return <><Breadcrumbs items={crumbs} /><ErrorState error={alert.error} onRetry={() => void alert.refetch()} /></>
  if (alert.isPending) return <><Breadcrumbs items={crumbs} /><Loading /></>
  return <Body a={alert.data} crumbs={crumbs} />
}

function Body({ a, crumbs }: { a: Alert; crumbs: { label: string; to: string }[] }) {
  const { t } = useTranslation('detection')
  return (
    <>
      <PageHeader breadcrumbs={crumbs} title={a.signature} stories={['S-IDS-1']}
        lead={<><SeverityChip severity={a.severity} /><span className="tabular-nums">{t('alert.meta', { count: a.count, time: fmtDateTime(a.last_seen) })}</span></>} />
      <div className="grid gap-x-8 lg:grid-cols-[minmax(0,1fr)_380px]">
        <div className="min-w-0">
          <Section id="handling" title={t('alert.handling')}><Card><AlertHandling a={a} /></Card></Section>
          <Section id="cves" title={t('alert.cves')}><Card><AlertCves a={a} /></Card></Section>
        </div>
        <Section id="facts" title={t('alert.facts')}><Card><DrawerFacts items={alertFacts(t, a)} /></Card></Section>
      </div>
    </>
  )
}
