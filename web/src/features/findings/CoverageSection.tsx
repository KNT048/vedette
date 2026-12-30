import { useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { Collapse } from '@/components/ui/collapse'
import { PageHeader } from '@/components/common/PageHeader'
import { DataTable, type ColumnDef } from '@/components/common/DataTable'
import { EmptyState, QueryState } from '@/components/common/States'
import { DistributionBar, Legend, Stat, StatGroup } from '@/components/common/Stat'
import { ExpandToggle } from '@/components/common/ListParts'
import { InfoTip } from '@/components/common/InfoTip'
import { StateDot } from '@/components/common/StateDot'
import { fmtAgo, fmtDateTime, fmtNumber } from '@/lib/format'
import { useCoverage } from './api'
import { coverageRows, share, type CoverageRow as Row } from './coverage'
import type { Coverage } from './types'

type UnjudgedRow = NonNullable<Coverage['unjudged']>['causes'][number]

/** Settings → Diagnostics (admin): how well the last match pass could decide the CVEs your software might have (S-MIT-1). A short
 *  health summary first (decided, maybe affected, nothing can judge, the distribution data's completeness); the tables behind it
 *  open on demand. */
export default function CoverageSection() {
  const { t } = useTranslation('findings')
  const q = useCoverage()
  return (
    <div className="grid max-w-5xl grid-cols-[minmax(0,1fr)]">
      <PageHeader title={t('common:shell.diagnostics')} meta={t('coverage.meta')} info={t('coverage.info')} stories={['S-MIT-1']} />
      <QueryState query={q}>{(c) => (c.at === null ? <EmptyState title={t('common:shell.diagnostics')}>{t('coverage.none')}</EmptyState> : <CoverageBody c={c} />)}</QueryState>
    </div>
  )
}

/** The summary, then the details, each folded. */
function CoverageBody({ c }: { c: Coverage }) {
  const { t } = useTranslation('findings')
  const fmt = fmtNumber
  const decided = c.decided.reduce((n, d) => n + d.affected + d.not_affected, 0)
  const other = c.possible.reduce((n, p) => n + (p.cause.startsWith('other') ? p.count : 0), 0) // every class nobody is told the reason of
  const undecided = c.possible.reduce((n, p) => n + p.count, 0) - other
  const u = c.unjudged
  const unjudged = u ? u.causes.reduce((s, r) => s + r.installations, 0) : 0
  const missed = c.distro_missed
  const parts = [
    { key: 'decided', label: t('coverage.part.decided'), value: decided, tone: 'bg-ok-vivid' },
    { key: 'undecided', label: t('coverage.part.undecided'), value: undecided, tone: 'bg-warn-vivid' },
    { key: 'other', label: t('coverage.part.other'), value: other, tone: 'bg-faint' },
  ]
  return (
    <>
      {/* the checks in one block (each count once, in the legend); installations are another unit, said on their own line below */}
      <StatGroup label={t('coverage.summary')} className="mb-3">
        <Stat label={t('coverage.decidedLabel')} value={share(decided, c.pairs)} unit={t('coverage.ofChecks', { n: fmt(c.pairs) })}>
          <DistributionBar parts={parts} label={t('coverage.summary')} />
          <div className="flex flex-wrap items-center gap-x-1">
            <Legend parts={parts} />
            {other > 0 ? <InfoTip topic={t('coverage.part.other')}>{t('coverage.part.otherInfo')}</InfoTip> : null}
          </div>
        </Stat>
      </StatGroup>
      {u ? <p className="mb-1 text-sm">{t('coverage.unjudged.line', { n: fmt(unjudged), total: fmt(u.installations) })}</p> : null}
      <div className="mb-8 flex flex-wrap items-center gap-x-5 gap-y-1.5 text-meta text-muted">
        <span title={fmtDateTime(c.at)}>{t('coverage.at', { at: fmtAgo(c.at), devices: fmt(c.devices), lines: fmt(c.lines), pairs: fmt(c.pairs) })}</span>
        <span className="flex items-center gap-1">
          {!missed ? <StateDot tone="off">{t('coverage.missed.short.next')}</StateDot>
            : missed.pairs === 0 ? <StateDot tone="ok">{t('coverage.missed.short.none')}</StateDot>
              : <StateDot tone="danger">{t('coverage.missed.short.some', { n: fmt(missed.pairs) })}</StateDot>}
          <InfoTip topic={t('coverage.missed.title')}>{t('coverage.missed.info')}</InfoTip>
        </span>
      </div>
      {missed && missed.pairs > 0 ? (
        <p role="status" className="-mt-5 mb-8 max-w-3xl text-meta font-medium text-danger">{t('coverage.missed.some', { n: fmt(missed.pairs), exploited: fmt(missed.exploited),
          list: missed.packages.map((p) => `${p.package} (${p.distro} ${p.release}) ${fmt(p.pairs)}`).join(', ') })}</p>
      ) : null}
      {c.older_loading ? <p role="status" className="-mt-5 mb-8 flex max-w-3xl items-center gap-1 text-meta text-muted">{t('coverage.olderLoading')}<InfoTip topic={t('coverage.olderLoading')}>{t('coverage.olderLoadingInfo')}</InfoTip></p> : null}
      <div className="grid divide-y divide-rule border-y border-rule">
        <Fold id="coverage" title={t('coverage.details.table')} note={t('coverage.details.tableNote', { decided: fmt(c.decided.length), undecided: fmt(c.possible.length) })}>
          <CoverageTable c={c} />
        </Fold>
        <Fold id="unjudged" title={t('coverage.unjudged.title')} info={t('coverage.unjudged.info')}
          note={!u ? t('coverage.next') : t('coverage.unjudged.causes', { count: u.causes.length })}>
          <Unjudged c={c} />
        </Fold>
        <Fold id="identity" title={t('coverage.details.identity')} note={t('coverage.details.identityNote', { n: fmt(c.identity.find((m) => m.method === 'none')?.lines ?? 0) })}>
          <dl className="grid max-w-md grid-cols-[minmax(0,1fr)_auto] gap-x-6 gap-y-1 text-sm">
            {c.identity.map((m) => [
              <dt key={`${m.method}-k`} className="text-muted">{t(`coverage.methodName.${m.method}`)}</dt>,
              <dd key={`${m.method}-v`} className="text-right tabular-nums">{fmt(m.lines)}</dd>,
            ])}
          </dl>
          {c.outside_window > 0 ? <p className="mt-3 flex max-w-3xl items-center gap-1 text-meta text-muted">{t('coverage.outsideWindow', { n: fmt(c.outside_window) })}<InfoTip topic={t('coverage.details.identity')}>{t('coverage.outsideWindowInfo', { pairs: c.outside_window_pairs })}</InfoTip></p> : null}
        </Fold>
      </div>
    </>
  )
}

/** One folded part of the details: its title, a quiet one-line note beside it, the content when opened. */
function Fold({ id, title, note, info, children }: { id: string; title: string; note?: ReactNode; info?: ReactNode; children: ReactNode }) {
  const [open, setOpen] = useState(false)
  return (
    <section id={id} aria-label={title} className="py-3">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <ExpandToggle open={open} onToggle={() => setOpen((o) => !o)} controls={`${id}-body`}>{title}</ExpandToggle>
        {info ? <InfoTip topic={title}>{info}</InfoTip> : null}
        {note ? <span className="text-meta text-faint">{note}</span> : null}
      </div>
      <Collapse id={`${id}-body`} open={open} className="pt-3 pb-2">{children}</Collapse>
    </section>
  )
}

function CoverageTable({ c }: { c: Coverage }) {
  const { t } = useTranslation('findings')
  const fmt = (n: number | null) => (n === null ? '' : fmtNumber(n))
  const label = (r: Row) => (r.outcome === 'decided' ? t(`coverage.by.${r.name}`, { defaultValue: r.name }) : t(`coverage.cause.${r.name}`, { defaultValue: r.name }))
  const num = (n: number | null) => <span className="tabular-nums">{fmt(n)}</span>
  const reasons = (r: Row) => (r.details.length ? r.details.map((d) => `${t(`coverage.cause.${d.detail}`, { defaultValue: d.detail })} ${fmt(d.count)}`).join(' · ')
    // a count kept from a pass before the matcher named its reasons: say when they come rather than leave the cell blank
    : r.outcome === 'undecided' && !r.name.startsWith('other') ? t('coverage.detailsNext') : '')
  const columns: ColumnDef<Row>[] = [
    { id: 'outcome', header: t('coverage.col.outcome'), enableSorting: false, accessorFn: (r) => r.outcome, cell: ({ row }) => t(`coverage.outcome.${row.original.outcome}`) },
    { id: 'source', header: t('coverage.col.source'), enableSorting: false, accessorFn: (r) => label(r), cell: ({ row }) => <span title={t(`coverage.byInfo.${row.original.name}`, { defaultValue: row.original.name })}>{label(row.original)}</span> },
    { id: 'detail', header: t('coverage.col.detail'), enableSorting: false, accessorFn: (r) => r.details.map((d) => d.detail).join(' '),
      cell: ({ row }) => <span className="text-meta text-muted">{reasons(row.original)}</span> },
    { id: 'affected', header: t('coverage.col.affected'), enableSorting: false, accessorFn: (r) => r.affected, cell: ({ row }) => num(row.original.affected) },
    { id: 'notAffected', header: t('coverage.col.notAffected'), enableSorting: false, accessorFn: (r) => r.notAffected, cell: ({ row }) => num(row.original.notAffected) },
    { id: 'pairs', header: t('coverage.col.pairs'), enableSorting: false, accessorFn: (r) => r.pairs, cell: ({ row }) => num(row.original.pairs) },
    { id: 'share', header: t('coverage.col.share'), enableSorting: false, accessorFn: (r) => r.pairs, cell: ({ row }) => <span className="tabular-nums">{share(row.original.pairs, c.pairs)}</span> },
  ]
  // seven columns: on a phone and beside the settings menu a row names its figures instead
  return <DataTable urlKey="coverage" data={coverageRows(c)} columns={columns} caption={t('coverage.caption')} pageSize={50} listBelow={44} mobileRow={(r) => (
    <div className="grid gap-1">
      <div className="flex flex-wrap items-baseline justify-between gap-x-3">
        <span className="font-medium" title={t(`coverage.byInfo.${r.name}`, { defaultValue: r.name })}>{label(r)}</span>
        <span className="text-meta text-muted">{t(`coverage.outcome.${r.outcome}`)}</span>
      </div>
      {reasons(r) ? <p className="text-meta text-muted">{reasons(r)}</p> : null}
      <dl className="flex flex-wrap gap-x-4 gap-y-0.5 text-meta">
        {([['affected', fmt(r.affected)], ['notAffected', fmt(r.notAffected)], ['pairs', fmt(r.pairs)], ['share', share(r.pairs, c.pairs)]] as const).map(([k, v]) => (v
          ? <div key={k} className="flex gap-1.5"><dt className="text-muted">{t(`coverage.col.${k}`)}</dt><dd className="tabular-nums">{v}</dd></div> : null))}
      </dl>
    </div>
  )} />
}

/** The installations nothing on the box can judge, by cause: their CVEs are never checked, so the table above does not show them. */
function Unjudged({ c }: { c: Coverage }) {
  const { t } = useTranslation('findings')
  const u = c.unjudged
  const columns: ColumnDef<UnjudgedRow>[] = [
    { id: 'cause', header: t('coverage.unjudged.col.cause'), enableSorting: false, accessorFn: (r) => r.cause,
      cell: ({ row }) => <span title={row.original.cause}>{t(`coverage.unjudged.cause.${row.original.cause}`)}</span> },
    { id: 'installations', header: t('coverage.unjudged.col.installations'), enableSorting: false, accessorFn: (r) => r.installations,
      cell: ({ row }) => <span className="tabular-nums">{fmtNumber(row.original.installations)}</span> },
    { id: 'exploited', header: t('coverage.unjudged.col.exploited'), enableSorting: false, accessorFn: (r) => r.exploited,
      cell: ({ row }) => <span className="tabular-nums">{fmtNumber(row.original.exploited)}</span> },
  ]
  if (!u) return <p className="text-meta text-muted">{t('coverage.next')}</p>
  return (
    <>
      <DataTable urlKey="unjudged" data={u.causes} columns={columns} caption={t('coverage.unjudged.title')} pageSize={10}
        empty={<EmptyState title={t('coverage.unjudged.title')}>{t('coverage.unjudged.none')}</EmptyState>} />
      {u.named.length > 0
        ? <p className="mt-2 max-w-3xl text-meta text-muted">{t('coverage.unjudged.named', {
          list: u.named.map((h) => `${h.software} (${h.exploited}) ${fmtNumber(h.installations)}`).join(', ') })}</p>
        : null}
    </>
  )
}
