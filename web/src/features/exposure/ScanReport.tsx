import type { ReactNode } from 'react'
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { Card } from '@/components/common/Card'
import { Notice, Section } from '@/components/common/PageHeader'
import { Chip } from '@/components/common/StatusChip'
import { SeverityBadge } from '@/components/common/status'
import { Loading } from '@/components/common/States'
import { ApiError } from '@/lib/api'
import { fmtDateTime, fmtNumber } from '@/lib/format'
import { useScanReport } from './api'
import type { ReportIssue, ReportService, ScanReport as Report } from './types'

const link = 'text-accent underline-offset-4 hover:underline [overflow-wrap:anywhere]'
const enc = encodeURIComponent

/** One list of the report: its title with the count, the rows, and "and N more" with a link to where every row is. */
function List<T>({ title, rows, total, more, render }: { title: string; rows: T[]; total: number; more: ReactNode; render: (r: T) => ReactNode }) {
  const { t } = useTranslation('exposure')
  if (rows.length === 0) return null
  return (
    <div className="grid gap-1">
      <h3 className="text-sm font-medium">{title}</h3>
      <ul className="divide-y divide-rule rounded-md border border-rule">{rows.map(render)}</ul>
      {total > rows.length ? <p className="text-meta text-muted">{t('report.more', { count: total - rows.length })} {more}</p> : null}
    </div>
  )
}

function ServiceLine({ v }: { v: ReportService }) {
  const { t } = useTranslation('exposure')
  return (
    <li className="grid gap-0.5 px-3 py-2 text-meta">
      <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
        {v.risk ? <Chip tone={v.risk === 'high' ? 'danger' : 'warn'}>{t(`report.risk.${v.risk}`)}</Chip> : null}
        <span className="font-medium">{v.service}</span>
        <span className="text-muted">{t('report.on', { where: v.where, port: v.port })}</span>
      </span>
      {v.why ? <span className="text-muted">{v.why}</span> : null}
    </li>
  )
}

function IssueLine({ i }: { i: ReportIssue }) {
  const { t } = useTranslation('exposure')
  return (
    <li className="flex flex-wrap items-center gap-x-2 gap-y-1 px-3 py-2 text-meta">
      <SeverityBadge severity={i.severity} compact />
      <span className="font-medium [overflow-wrap:anywhere]">{i.title}</span>
      <span className="text-muted">{i.where}</span>
      {i.exploited ? <Chip tone="danger" shape="solid">{t('report.exploited')}</Chip> : null}
    </li>
  )
}

/** The report of one external scan, kept with it when it ended (#1516): the head of its run page. What changed since the previous scan,
 *  the risky services open to the Internet, the new issues and the open ones, and how its email went. */
export function ScanReport({ runId }: { runId: string }) {
  const { t } = useTranslation('exposure')
  const q = useScanReport(runId)
  if (q.isPending) return <Loading />
  if (q.error) {
    const none = q.error instanceof ApiError && q.error.status === 404
    return <Card className="mb-6"><p className="text-meta text-muted">{none ? t('report.none') : t('report.failed')}</p></Card>
  }
  return <ReportBody r={q.data} />
}

function ReportBody({ r }: { r: Report }) {
  const { t } = useTranslation('exposure')
  const issuesHref = `/exposure/${enc(r.target_id)}?tab=issues`
  const servicesHref = `/exposure/${enc(r.target_id)}?tab=services`
  const o = r.open_issues
  const exploited = r.new_issues.filter((i) => i.exploited).length
  return (
    <Section id="scan-report" title={t('report.title')} description={t('report.ended', { when: fmtDateTime(r.ended_at) })}>
      <Card className="mb-6 grid gap-4">
        {r.outcome !== 'done' ? (
          <Notice tone="warn" role="note" className="mb-0" title={t(`report.outcome.${r.outcome}`)}>
            {r.outcome_reason ? <p>{r.outcome_reason}</p> : null}
            {r.not_checked.length ? (
              <ul className="list-disc pl-5 text-meta" aria-label={t('report.notChecked')}>{r.not_checked.map((n, i) => <li key={i}>{n.text}</li>)}</ul>
            ) : null}
          </Notice>
        ) : null}
        <p className="text-sm">
          {r.baseline ? t('report.baseline') : t('report.since', { opened: fmtNumber(r.new_services_total), closed: fmtNumber(r.closed_services_total), issues: fmtNumber(r.new_issues_total) })}
          {exploited > 0 ? <> {t('report.exploitedNew', { count: exploited })}</> : null}
        </p>
        <dl className="flex flex-wrap gap-x-6 gap-y-2 text-meta">
          <div><dt className="text-muted">{t('report.openServices')}</dt><dd className="text-lg font-semibold">{fmtNumber(r.open_services)}</dd></div>
          <div><dt className="text-muted">{t('report.riskyServices')}</dt><dd className={`text-lg font-semibold ${r.risky_services.length ? 'text-danger' : ''}`}>{fmtNumber(r.risky_services.length)}</dd></div>
          <div><dt className="text-muted">{t('report.openIssues')}</dt><dd className="text-lg font-semibold">{t('report.bySeverity', { critical: o.critical, high: o.high, medium: o.medium, low: o.low })}</dd></div>
        </dl>
        <List title={t('report.riskyTitle')} rows={r.risky_services} total={r.risky_services.length} more={null} render={(v) => <ServiceLine key={`${v.where}:${v.port}`} v={v} />} />
        <List title={t('report.newIssues', { count: r.new_issues_total })} rows={r.new_issues} total={r.new_issues_total} more={<Link to={issuesHref} className={link}>{t('report.seeIssues')}</Link>}
          render={(i) => <IssueLine key={i.id} i={i} />} />
        <List title={t('report.newServices', { count: r.new_services_total })} rows={r.new_services} total={r.new_services_total} more={<Link to={servicesHref} className={link}>{t('report.seeServices')}</Link>}
          render={(v) => <ServiceLine key={`${v.where}:${v.port}`} v={v} />} />
        <List title={t('report.closedServices', { count: r.closed_services_total })} rows={r.closed_services} total={r.closed_services_total} more={null}
          render={(v) => <ServiceLine key={`${v.where}:${v.port}`} v={v} />} />
        {r.top_issues.length > 0 ? (
          <details className="group">
            <summary className="cursor-pointer text-sm font-medium">{t('report.topIssues', { count: r.top_issues.length })}</summary>
            <ul className="mt-1 divide-y divide-rule rounded-md border border-rule">{r.top_issues.map((i) => <IssueLine key={i.id} i={i} />)}</ul>
            <p className="mt-1 text-meta"><Link to={issuesHref} className={link}>{t('report.seeIssues')}</Link></p>
          </details>
        ) : null}
        {r.emailed ? (
          <p className={`text-meta ${r.emailed.ok ? 'text-muted' : 'text-danger'}`}>
            {r.emailed.ok ? t('report.emailed', { when: fmtDateTime(r.emailed.at) }) : t('report.emailFailed', { when: fmtDateTime(r.emailed.at), error: r.emailed.error ?? '' })}
          </p>
        ) : null}
      </Card>
    </Section>
  )
}
