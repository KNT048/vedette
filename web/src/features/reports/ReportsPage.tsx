import { useSearchParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import { PageHeader } from '@/components/common/PageHeader'
import { PageTabs } from '@/components/common/PageFrame'
import { loadedPart } from '@/components/common/loadedPart'
import { RequireModule } from '@/components/common/States'
import { useModuleEnabled } from '@/lib/modules'
import { useDefinition, useReportDocument } from './api'
import ReportTab, { emptyReport, NextSend, ReportActions } from './ReportTab'

const HistoryTab = loadedPart(() => import('./HistoryTab'))
const SettingsTab = loadedPart(() => import('./SettingsTab'))
const PdplTab = loadedPart(() => import('./PdplTab'))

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
  // the line of the next sending and the actions keep their place while they are read, so the report under them does not move
  const line = on && (tab === 'report' || tab === 'history') && !def.isError
  return (
    <>
      <PageHeader title={t('common:shell.reports')} summary={line ? <div className="min-h-5.5">{def.data ? <NextSend def={def.data} /> : null}</div> : null} stories={['S-REP-1', 'S-REP-2']}
        actions={on && live ? <ReportActions recipients={def.data?.recipients} /> : on && tab === 'report' && doc.isPending ? <span aria-hidden className="h-9" /> : null} />
      <RequireModule module="reports">
        <PageTabs label={t('page.tabs')} tabs={[
          { id: 'report', label: t('page.report'), panel: <ReportTab /> },
          { id: 'history', label: t('page.history'), panel: <HistoryTab /> },
          { id: 'settings', label: t('page.settings'), panel: <SettingsTab /> },
          { id: 'pdpl', label: t('page.pdpl'), panel: <PdplTab /> },
        ]} />
      </RequireModule>
    </>
  )
}
