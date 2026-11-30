import { useTranslation } from 'react-i18next'
import { PageHeader, Section } from '@/components/common/PageHeader'
import { DataTable, type ColumnDef } from '@/components/common/DataTable'
import { EmptyState, QueryState } from '@/components/common/States'
import { fmtDateTime, fmtNumber } from '@/lib/format'
import { useCoverage } from './api'
import { coverageRows, share, type CoverageRow as Row } from './coverage'
import type { Coverage } from './types'

type UnjudgedRow = NonNullable<Coverage['unjudged']>['causes'][number]

/** Settings → Diagnostics (admin): what the last match pass decided, by source, and why the rest is undecided, by reason (S-MIT-1). */
export default function CoverageSection() {
  const { t } = useTranslation('findings')
  const q = useCoverage()
  return (
    <>
      <PageHeader title={t('common:shell.diagnostics')} meta={t('coverage.meta')} info={t('coverage.info')} stories={['S-MIT-1']} />
      <QueryState query={q}>{(c) => (c.at === null ? <EmptyState title={t('common:shell.diagnostics')}>{t('coverage.none')}</EmptyState> : <CoverageBody c={c} />)}</QueryState>
    </>
  )
}

/** The pairs of the last pass, then what the pairs cannot show. */
function CoverageBody({ c }: { c: Coverage }) {
  return (
    <>
      <CoverageTable c={c} />
      <Unjudged c={c} />
      <DistroMissed c={c} />
    </>
  )
}

function CoverageTable({ c }: { c: Coverage }) {
  const { t } = useTranslation('findings')
  const fmt = (n: number | null) => (n === null ? '' : fmtNumber(n))
  const decided = c.decided.reduce((n, d) => n + d.affected + d.not_affected, 0)
  const undecided = c.possible.reduce((n, p) => n + p.count, 0)
  const other = c.possible.reduce((n, p) => n + (p.cause.startsWith('other') ? p.count : 0), 0) // every class nobody is told the reason of
  const label = (r: Row) => (r.outcome === 'decided' ? t(`coverage.by.${r.name}`, { defaultValue: r.name }) : t(`coverage.cause.${r.name}`, { defaultValue: r.name }))
  const columns: ColumnDef<Row>[] = [
    { id: 'outcome', header: t('coverage.col.outcome'), enableSorting: false, accessorFn: (r) => r.outcome, cell: ({ row }) => t(`coverage.outcome.${row.original.outcome}`) },
    { id: 'source', header: t('coverage.col.source'), enableSorting: false, accessorFn: (r) => label(r), cell: ({ row }) => <span title={row.original.name}>{label(row.original)}</span> },
    { id: 'detail', header: t('coverage.col.detail'), enableSorting: false, accessorFn: (r) => r.details.map((d) => d.detail).join(' '),
      cell: ({ row }) => <span className="text-meta text-muted">{row.original.details.length
        ? row.original.details.map((d) => `${t(`coverage.cause.${d.detail}`, { defaultValue: d.detail })} ${fmt(d.count)}`).join(' · ')
        // a count kept from a pass before the matcher named its reasons: say when they come rather than leave the cell blank
        : row.original.outcome === 'undecided' && !row.original.name.startsWith('other') ? t('coverage.detailsNext') : ''}</span> },
    { id: 'affected', header: t('coverage.col.affected'), enableSorting: false, accessorFn: (r) => r.affected, cell: ({ row }) => <span className="tabular-nums">{fmt(row.original.affected)}</span> },
    { id: 'notAffected', header: t('coverage.col.notAffected'), enableSorting: false, accessorFn: (r) => r.notAffected, cell: ({ row }) => <span className="tabular-nums">{fmt(row.original.notAffected)}</span> },
    { id: 'pairs', header: t('coverage.col.pairs'), enableSorting: false, accessorFn: (r) => r.pairs, cell: ({ row }) => <span className="tabular-nums">{fmt(row.original.pairs)}</span> },
    { id: 'share', header: t('coverage.col.share'), enableSorting: false, accessorFn: (r) => r.pairs, cell: ({ row }) => <span className="tabular-nums">{share(row.original.pairs, c.pairs)}</span> },
  ]
  const identity = c.identity.map((m) => t(`coverage.method.${m.method}`, { n: fmt(m.lines) })).join(', ')
  return (
    <Section id="coverage" label={t('coverage.caption')}
      description={<>
        <span className="block">{t('coverage.at', { at: fmtDateTime(c.at), devices: fmt(c.devices), lines: fmt(c.lines), pairs: fmt(c.pairs) })}</span>
        <span className="block font-medium text-ink">{t('coverage.decidedShare', { share: share(decided, c.pairs) })} · {t('coverage.undecidedShare', { share: share(undecided, c.pairs) })} · {t('coverage.otherShare', { share: share(other, c.pairs) })}</span>
        <span className="block">{t('coverage.identity', { list: identity })}</span>
        {c.outside_window > 0 ? <span className="block">{t('coverage.outsideWindow', { n: fmt(c.outside_window) })}</span> : null}
      </>}>
      <DataTable urlKey="coverage" data={coverageRows(c)} columns={columns} caption={t('coverage.caption')} pageSize={50} />
    </Section>
  )
}

/** The installations nothing on the box can judge, by cause: their CVEs are never paired, so the table above does not show them. */
function Unjudged({ c }: { c: Coverage }) {
  const { t } = useTranslation('findings')
  const u = c.unjudged
  const n = u ? u.causes.reduce((s, r) => s + r.installations, 0) : 0
  const columns: ColumnDef<UnjudgedRow>[] = [
    { id: 'cause', header: t('coverage.unjudged.col.cause'), enableSorting: false, accessorFn: (r) => r.cause,
      cell: ({ row }) => <span title={row.original.cause}>{t(`coverage.unjudged.cause.${row.original.cause}`)}</span> },
    { id: 'installations', header: t('coverage.unjudged.col.installations'), enableSorting: false, accessorFn: (r) => r.installations,
      cell: ({ row }) => <span className="tabular-nums">{fmtNumber(row.original.installations)}</span> },
    { id: 'exploited', header: t('coverage.unjudged.col.exploited'), enableSorting: false, accessorFn: (r) => r.exploited,
      cell: ({ row }) => <span className="tabular-nums">{fmtNumber(row.original.exploited)}</span> },
  ]
  return (
    <Section id="unjudged" title={t('coverage.unjudged.title')} info={t('coverage.unjudged.info')}
      description={!u ? t('coverage.next') : t('coverage.unjudged.summary', { n: fmtNumber(n), total: fmtNumber(u.installations), share: share(n, u.installations) })}>
      {u
        ? <DataTable urlKey="unjudged" data={u.causes} columns={columns} caption={t('coverage.unjudged.title')} pageSize={10}
          empty={<EmptyState title={t('coverage.unjudged.title')}>{t('coverage.unjudged.none')}</EmptyState>} />
        : <p className="p-4 text-meta text-muted">{t('coverage.next')}</p>}
      {u && u.named.length > 0
        ? <p className="px-4 pb-4 text-meta text-muted">{t('coverage.unjudged.named', {
          list: u.named.map((h) => `${h.software} (${h.exploited}) ${fmtNumber(h.installations)}`).join(', ') })}</p>
        : null}
    </Section>
  )
}

/** The distribution's completeness: pairs a loaded distribution row states that the pass did not relate (0 by construction). */
function DistroMissed({ c }: { c: Coverage }) {
  const { t } = useTranslation('findings')
  const m = c.distro_missed
  let text = t('coverage.next')
  if (m && m.pairs === 0) text = t('coverage.missed.none')
  else if (m) {
    text = t('coverage.missed.some', { n: fmtNumber(m.pairs), exploited: fmtNumber(m.exploited),
      list: m.packages.map((p) => `${p.package} (${p.distro} ${p.release}) ${fmtNumber(p.pairs)}`).join(', ') })
  }
  return (
    <Section id="distro-missed" title={t('coverage.missed.title')} info={t('coverage.missed.info')}>
      <p className={m && m.pairs > 0 ? 'p-4 text-meta font-medium text-ink' : 'p-4 text-meta text-muted'}>{text}</p>
    </Section>
  )
}
