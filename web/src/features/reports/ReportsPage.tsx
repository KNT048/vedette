import { lazy, Suspense } from 'react'
import { useSearchParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import { PageHeader } from '@/components/common/PageHeader'
import { PageTabs } from '@/components/common/PageFrame'
import { Loading, RequireModule } from '@/components/common/States'
import { useModuleEnabled } from '@/lib/modules'
import { useDefinition, useReportDocument } from './api'
import { emptyReport, NextSend, ReportActions } from './ReportTab'

const ReportTab = lazy(() => import('./ReportTab'))
const HistoryTab = lazy(() => import('./HistoryTab'))
const SettingsTab = lazy(() => import('./SettingsTab'))
const PdplTab = lazy(() => import('./PdplTab'))

/**
 * Reports (S-REP-1, S-REP-2). The header says when the report goes out next and to whom (on the Report and History tabs: Settings sets
 * it, and the assessment is another document); on the Report tab it carries the report's actions, Print and Send now. The report itself opens with where
 * things stand, so the header does not say it again.
 */
export default function ReportsPage() {
  const { t } = useTranslation('reports')
  const on = useModuleEnabled('reports') === true
  const [params] = useSearchParams()
  const tab = params.get('tab') ?? 'report'
  const def = useDefinition(on)
  const doc = useReportDocument(on && tab === 'report')
  const live = tab === 'report' && !!doc.data && !emptyReport(doc.data)
  const tabPanel = (panel: React.ReactNode) => <Suspense fallback={<Loading />}>{panel}</Suspense>
  return (
    <>
      <PageHeader title={t('common:shell.reports')} summary={on && def.data && (tab === 'report' || tab === 'history') ? <NextSend def={def.data} /> : null} stories={['S-REP-1', 'S-REP-2']}
        actions={on && live ? <ReportActions recipients={def.data?.recipients} /> : null} />
      <RequireModule module="reports">
        <PageTabs label={t('page.tabs')} tabs={[
          { id: 'report', label: t('page.report'), panel: tabPanel(<ReportTab />) },
          { id: 'history', label: t('page.history'), panel: tabPanel(<HistoryTab />) },
          { id: 'settings', label: t('page.settings'), panel: tabPanel(<SettingsTab />) },
          { id: 'pdpl', label: t('page.pdpl'), panel: tabPanel(<PdplTab />) },
        ]} />
      </RequireModule>
    </>
  )
}
