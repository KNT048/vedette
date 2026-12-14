import { Link, useNavigate } from 'react-router'
import { useTranslation } from 'react-i18next'
import { DataTable, type ColumnDef } from '@/components/common/DataTable'
import { EmptyState, QueryState } from '@/components/common/States'
import { fmtDateTime, fmtEnd } from '@/lib/format'
import { isLive, useRows } from './api'
import { runHref } from './node'
import { RunState } from './NodeParts'
import type { Scan, TargetNode } from './types'

const link = 'font-medium tabular-nums text-ink no-underline underline-offset-4 hover:underline'

/** The runs of this target, newest first: who or what started each, how deep, how it ended and what it changed. A scan's report, steps
 *  and log are on its run page: a click on its row opens it (#1516). */
export function ScansPanel({ node }: { node: TargetNode }) {
  const q = useRows(node.id, 'scans', { poll: isLive(node.last_scan) })
  return <QueryState query={q}>{(d) => <ScansTable node={node} scans={d.items} />}</QueryState>
}

const when = (s: Scan) => s.started_at ?? s.queued_at

function ScansTable({ node, scans }: { node: TargetNode; scans: Scan[] }) {
  const { t } = useTranslation('exposure')
  const navigate = useNavigate()
  const columns: ColumnDef<Scan>[] = [
    { id: 'when', header: t('scans.col.when'), accessorFn: when, cell: ({ row }) => {
      const s = row.original
      return <span className="grid gap-0.5"><Link className={link} to={runHref(s.run_id)}>{fmtDateTime(when(s))}</Link>{s.ended_at && s.started_at ? <span className="text-caption text-muted">{t('scans.ended', { end: fmtEnd(s.started_at, s.ended_at) })}</span> : null}</span>
    } },
    { id: 'trigger', header: t('scans.col.trigger'), accessorFn: (s) => s.trigger, cell: ({ row }) => <span className="grid gap-0.5 text-meta"><span>{row.original.trigger === 'manual' ? t('scans.by', { who: row.original.requested_by }) : t(`scans.trigger.${row.original.trigger}`)}</span><span className="text-caption text-muted">{t(`scans.set.${row.original.set}`)}</span></span> },
    // the depth only when the runs differ in it (every scan of a proven target is a deep scan): no column that repeats one word
    ...(new Set(scans.map((s) => s.mode)).size > 1 ? [{ id: 'mode', header: t('scans.col.mode'), accessorFn: (s: Scan) => s.mode, cell: ({ row }: { row: { original: Scan } }) => <span className="text-meta">{t(`run.mode.${row.original.mode}`)}</span> } satisfies ColumnDef<Scan>] : []),
    { id: 'status', header: t('scans.col.status'), accessorFn: (s) => s.status, cell: ({ row }) => <RunState scan={row.original} /> },
    { id: 'result', header: t('scans.col.result'), enableSorting: false, cell: ({ row }) => <Result s={row.original} /> },
  ]
  return (
    <DataTable urlKey="exposure-scans" caption={t('scans.caption', { value: node.value })} data={scans} columns={columns} pageSize={25} initialSort={[{ id: 'when', desc: true }]}
      onRowClick={(s) => navigate(runHref(s.run_id))}
      mobileRow={(s) => (
        <div className="grid gap-1.5">
          <div className="flex flex-wrap items-center gap-2"><Link className={link} to={runHref(s.run_id)}>{fmtDateTime(when(s))}</Link><RunState scan={s} /></div>
          <span className="text-meta text-muted">{s.trigger === 'manual' ? t('scans.by', { who: s.requested_by }) : t(`scans.trigger.${s.trigger}`)} · {t(`scans.set.${s.set}`)} · {t(`run.mode.${s.mode}`)}</span>
          <Result s={s} />
        </div>
      )}
      empty={<EmptyState title={t('scans.emptyTitle')}>{t('scans.emptyBody')}</EmptyState>} />
  )
}

/** What a run left (services and issues, with what was new or closed), or why it did not finish. */
function Result({ s }: { s: Scan }) {
  const { t } = useTranslation('exposure')
  const c = s.counts
  return (
    <span className="grid gap-0.5 text-meta">
      {c ? <span>{t('run.result', { services: c.services, newServices: c.new_services, closed: c.closed_services, issues: c.issues, newIssues: c.new_issues })}</span> : null}
      {s.waiting_for ? <span className="text-muted">{t('run.waitingFor', { what: s.waiting_for })}</span> : null}
      {s.error || s.stop_reason ? <span className={s.status === 'failed' ? 'text-danger' : 'text-muted'}>{s.error ?? s.stop_reason}</span> : null}
      {!c && !s.waiting_for && !s.error && !s.stop_reason ? <span className="text-muted">—</span> : null}
    </span>
  )
}
