import { useNavigate } from 'react-router'
import { useTranslation } from 'react-i18next'
import { CornerDownRight } from 'lucide-react'
import { PageHeader, Section } from '@/components/common/PageHeader'
import { PageTabs } from '@/components/common/PageFrame'
import { EmptyState, QueryState, RequireModule } from '@/components/common/States'
import { Chip } from '@/components/common/StatusChip'
import { DataTable, type ColumnDef } from '@/components/common/DataTable'
import { DependencyLink } from '@/components/common/DependencyLink'
import { fmtDateTime, fmtNumber, fmtRelative } from '@/lib/format'
import { AnchorRedirect, ScrollToHash } from './anchors'
import { BoxIpPanel } from './BoxIpPanel'
import { GreenboneSetting } from './GreenbonePanel'
import { InfoLine } from '@/components/common/InfoLine'
import { RowTitle } from '@/components/common/ListParts'
import { IssuesCell, ProofChip, ScanCell, ServicesCell } from './NodeParts'
import { AddTargetDialog } from './TargetDialogs'
import { useTree } from './api'
import { depths, proven } from './node'
import type { TargetNode } from './types'

// Old #anchor → tab: before the tabs these were stacked blocks of one page.
const ANCHOR_TAB: Record<string, string> = { targets: 'targets', 'box-ip': 'settings', 'box-ignored': 'settings', greenbone: 'settings' }

// modules.md: the module's API is read only while the module is on; off, the page says so and calls nothing.
export default function ExposurePage() {
  return <RequireModule module="exposure" page><ExposureView /></RequireModule>
}

function ExposureView() {
  const { t } = useTranslation('exposure')
  const q = useTree()
  const items = q.data?.items
  const sum = (f: (n: TargetNode) => number) => items?.reduce((a, n) => a + f(n), 0) ?? 0
  const issues = sum((n) => n.counts.issues)
  const services = sum((n) => n.counts.services)
  const waiting = items?.filter((n) => n.enabled && !proven(n)).length ?? 0
  const scanned = items?.some((n) => n.last_scan) ?? false
  // One line under the title: the four figures (targets, open services, open issues, last scan), then what waits on a person, or that
  // nothing was found. It replaces the four KPI cards: four numbers read better in one line than in four boxes.
  const last = items?.map((n) => n.last_scan?.started_at).filter((x): x is string => !!x).sort().at(-1)
  const fig = (n: number, label: string, hot = false) => <span className="whitespace-nowrap"><strong className={hot ? 'font-semibold text-ink tabular-nums' : 'font-medium text-ink tabular-nums'}>{fmtNumber(n)}</strong> {label}</span>
  const dot = <span aria-hidden className="text-faint">·</span>
  const status = !items ? null
    : items.length === 0 ? t('title.none')
    // one target: its row already says all of it, word for word
    : items.length === 1 ? null
    : (
      <span className="flex flex-wrap items-center gap-x-2 gap-y-1" data-testid="exposure-summary">
        {fig(items.length, t('kpi.targets', { count: items.length }))}{dot}
        {fig(services, t('kpi.services', { count: services }))}{dot}
        {fig(issues, t('kpi.issues', { count: issues }), issues > 0)}{dot}
        <span className="whitespace-nowrap">{last ? <span title={fmtDateTime(last)}>{t('summary.lastScan', { when: fmtRelative(last) })}</span> : t('summary.neverScanned')}</span>
        {waiting > 0 ? <>{dot}<span className="text-warn">{t('title.pending', { count: waiting })}</span></> : issues === 0 && services === 0 && scanned ? <>{dot}<span>{t('title.clean')}</span></> : null}
      </span>
    )
  return (
    <>
      <PageHeader title={t('common:shell.exposure')} stories={['S-EXP-1']} info={<><p>{t('rule')}</p><p>{t('tree.description')}</p><p>{t('tree.descriptionInfo')}</p><p>{t('tree.alsoElsewhere')}</p></>}
        summary={status} actions={items ? <AddTargetDialog items={items} /> : null} />
      <AnchorRedirect map={ANCHOR_TAB} />
      <QueryState query={q}>
        {(d) => {
          return (
            <>
              <ScrollToHash />
              <PageTabs label={t('tabs.label')} tabs={[
                { id: 'targets', label: t('tabs.targets'), panel: <TargetTree items={d.items} /> },
                { id: 'settings', label: t('tabs.settings'), panel: <>
                  <BoxIpPanel settings={d.box_ip} ignored={d.ignored} />
                  <GreenboneSetting />
                  <Section id="scan-settings" title={t('settings.scanTitle')} description={t('settings.scanDescription')}>
                    <DependencyLink reason={t('settings.scanReason')} to="/scans" label={t('settings.scanLink')} />
                  </Section>
                </> },
              ]} />
            </>
          )
        }}
      </QueryState>
    </>
  )
}

const INDENT = ['', 'ps-5', 'ps-10', 'ps-14', 'ps-16']

/** The value of a node in the tree: indented under its parent, which a screen reader hears as "under <parent>". */
function NodeName({ n, depth, parent }: { n: TargetNode; depth: number; parent?: string }) {
  const { t } = useTranslation('exposure')
  return (
    <span className={`flex min-w-0 items-start gap-1 ${INDENT[Math.min(depth, INDENT.length - 1)]}`}>
      {depth > 0 ? <CornerDownRight aria-hidden className="mt-0.5 size-3.5 shrink-0 text-muted" /> : null}
      <span className="grid min-w-0 gap-0.5">
        <RowTitle to={`/exposure/${encodeURIComponent(n.id)}`} className="break-all">{n.value}</RowTitle>
        {parent ? <span className="sr-only">{t('tree.under', { parent })}</span> : null}
        <span className="flex flex-wrap gap-1">
          {n.kind === 'ip' ? <Chip tone="off">{t(n.origin === 'box' ? 'tree.boxIp' : 'kind.ip')}</Chip> : null}
          {!n.enabled ? <Chip tone="off">{t('tree.off')}</Chip> : null}
        </span>
      </span>
    </span>
  )
}

/**
 * The targets as a tree: a name under a domain target sits under it, with whose proof covers it. The server sends the tree order
 * (each node right after its parent), so the table keeps it: no column sorts it into another order.
 */
function TargetTree({ items }: { items: TargetNode[] }) {
  const { t } = useTranslation('exposure')
  const navigate = useNavigate()
  const depth = depths(items)
  const byId = new Map(items.map((n) => [n.id, n]))
  const parentOf = (n: TargetNode) => (n.parent_id ? byId.get(n.parent_id)?.value : undefined)
  const columns: ColumnDef<TargetNode>[] = [
    { id: 'value', header: t('tree.col.target'), enableSorting: false, accessorFn: (r) => r.value, cell: ({ row }) => <NodeName n={row.original} depth={depth.get(row.original.id) ?? 0} parent={parentOf(row.original)} /> },
    { id: 'proof', header: t('tree.col.proof'), enableSorting: false, cell: ({ row }) => <ProofChip node={row.original} linkParent={false} /> },
    { id: 'scan', header: t('tree.col.scan'), enableSorting: false, cell: ({ row }) => <ScanCell node={row.original} /> },
    { id: 'services', header: t('tree.col.services'), enableSorting: false, cell: ({ row }) => <ServicesCell node={row.original} /> },
    { id: 'issues', header: t('tree.col.issues'), enableSorting: false, cell: ({ row }) => <IssuesCell node={row.original} /> },
  ]
  return (
    <section id="targets" aria-label={t('tree.title')}>
      <DataTable urlKey="exposure-tree" caption={t('tree.caption')} data={items} columns={columns} pageSize={50}
        onRowClick={(n) => void navigate(`/exposure/${encodeURIComponent(n.id)}`)}
        mobileRow={(n) => (
          <div className="grid gap-1.5">
            <NodeName n={n} depth={depth.get(n.id) ?? 0} parent={parentOf(n)} />
            <div className="flex flex-wrap items-center gap-2"><ProofChip node={n} linkParent={false} /></div>
            <ScanCell node={n} />
            <p className="text-meta">{t('tree.mobileCounts', { services: n.counts.services, issues: n.counts.issues })}</p>
          </div>
        )}
        empty={<EmptyState title={t('tree.emptyTitle')}><InfoLine topic={t('tree.emptyTitle')} info={t('tree.emptyBodyInfo')}>{t('tree.emptyBody')}</InfoLine></EmptyState>} />
    </section>
  )
}
