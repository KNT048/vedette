import { useCallback, useEffect, useRef, useState, type MouseEvent } from 'react'
import { Link, useSearchParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import { ListFilter, X } from 'lucide-react'
import { PageHeader, Notice } from '@/components/common/PageHeader'
import { DataTable, type ColumnDef } from '@/components/common/DataTable'
import { Fresh, keepRows, useLiveRead } from '@/components/common/Fresh'
import { FilterChips } from '@/components/common/FilterChips'
import { DeviceNames } from '@/components/common/ListTable'
import { useKeepListParams } from '@/components/common/listParams'
import { EmptyState, QueryState, RequireModule } from '@/components/common/States'
import { SeverityChip } from '@/components/common/status'
import { Chip } from '@/components/common/StatusChip'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Segmented } from '@/components/ui/segmented'
import { DropdownMenu, DropdownMenuCheckboxItem, DropdownMenuContent, DropdownMenuLabel, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { fmtAgo, fmtDateTime } from '@/lib/format'
import { useModules } from '@/lib/modules'
import { useCan } from '@/lib/session'
import { cn } from '@/lib/utils'
import { INCIDENTS_KEY, useChannels, useIncidents } from './api'
import { MAX_BULK_INCIDENTS } from './contract'
import { IncidentStatusChip } from './shared'
import { asks } from './access'
import { useNewChannel } from './NewChannel'
import { useAllKindsHidden } from './allKinds'
import { BulkDialog, DeliveryLine, isGroup, severityRank, toCases, useCaseTitle, useKindLabel, type Case, unsent, namedDevices } from './incidentParts'
import { IncidentDrawer } from './IncidentDrawer'
import { INCIDENT_KINDS, type Incident, type IncidentKind } from './types'

type BulkStatus = 'acknowledged' | 'resolved'
/** The two lists: Open = new + acknowledged, Resolved. `?severity=urgent` (new, high or critical) and `?sent=no` narrow Open; the
 *  summary under the title links there. */
type Tab = 'open' | 'resolved'
/** What a person must look at first: open, and high, critical, or asking a question nobody answered with yes or no. */
const needsYou = (i: Incident) => i.status !== 'resolved' && (i.severity === 'high' || i.severity === 'critical' || asks(i))
/** High or critical and nobody took it yet: what the menu's number and Home's red note count. */
const urgent = (i: Incident) => i.status === 'new' && (i.severity === 'high' || i.severity === 'critical')

/** The person of an access incident on its row (who and from where), and that it asks them something. */
function Who({ c }: { c: Case }) {
  const { t } = useTranslation('notify')
  const i = c.items[0]!
  if (i.kind !== 'access') return null
  // each fact once: what the title says is not said again under it
  const who = [i.account, i.address].filter((x) => x && !i.title.includes(x)).join(' · ')
  if (!who && !asks(i)) return null
  return (
    <span className="flex flex-wrap items-center gap-2">
      {who ? <span className="text-meta text-muted [overflow-wrap:anywhere]">{who}</span> : null}
      {asks(i) ? <Chip tone="accent">{t('incidents.asks')}</Chip> : null}
    </span>
  )
}

/** Tells the page which rows the table shows now (page, sort, filter), so the select-all banner never speaks of another page. */
function PageWatch({ ids, onChange }: { ids: string[]; onChange: (key: string) => void }) {
  const key = ids.join(',')
  useEffect(() => { onChange(key) }, [key, onChange])
  return null
}

function Content() {
  const { t } = useTranslation('notify')
  const q = useIncidents()
  // the link to set up channels only while none is on; the list is the admin's, so others (403) see no link to a page they cannot open
  const admin = useCan('admin')
  const channels = useChannels({ retry: false, enabled: admin }) // not asked of a role that would get 403
  const noChannel = channels.data !== undefined && !channels.data.channels.some((c) => c.enabled)
  const newChannel = useNewChannel() // its dialogs stay mounted after the save turns a channel on and the button goes
  const [params, setParams] = useSearchParams()
  const tab: Tab = params.get('tab') === 'resolved' ? 'resolved' : 'open'
  const onlyUrgent = params.get('severity') === 'urgent'
  const onlyUnsent = params.get('sent') === 'no'
  const setParam = (k: string, v: string) => { const p = new URLSearchParams(params); if (v) p.set(k, v); else p.delete(k); setParams(p, { replace: true }) }
  // a container-only install cannot run the honeypot (module state available=false): no trap can be touched, so no trap filter
  const noTraps = useModules().data?.modules.find((m) => m.id === 'honeypot')?.available === false
  const kinds = INCIDENT_KINDS.filter((k) => k !== 'trap' || !noTraps)
  // The kind filter is in the address (?kind=trap), so a link shows what its sender saw. All kinds leaves out the kinds the viewer chose
  // (a new device by default) and the counts follow it; ?kind=every shows every kind (Home's count links there).
  const [chosenHidden, setShown] = useAllKindsHidden()
  const kindParam = params.get('kind')
  const every = kindParam === 'every'
  const kind: IncidentKind | 'all' = kindParam && (kinds as readonly string[]).includes(kindParam) ? kindParam : 'all'
  const hidden: ReadonlySet<string> = every ? new Set() : chosenHidden
  const can = useCan('operator')
  const caseTitle = useCaseTitle()
  const keep = useKeepListParams()
  const kindLabel = useKindLabel()
  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set())
  const [bulk, setBulk] = useState<BulkStatus | null>(null)
  const opener = useRef<HTMLButtonElement>(null)
  const all = q.data?.incidents ?? []
  const inAll = all.filter((a) => !hidden.has(a.kind))
  const openRows = inAll.filter((a) => a.status !== 'resolved')
  const fresh = inAll.filter((a) => a.status === 'new').length
  const inTab = (x: Tab) => all.filter((a) => (x === 'open' ? a.status !== 'resolved' && (!onlyUrgent || urgent(a)) && (!onlyUnsent || unsent(a)) : a.status === 'resolved'))
  const tabRows = inTab(tab)
  const rows = tabRows.filter((a) => (kind === 'all' ? !hidden.has(a.kind) : a.kind === kind))
  const cases = toCases(rows)
  // what All kinds leaves out of this list: said beside the filter, so an empty list never reads as "nothing happened"
  const leftOut = kind === 'all' ? tabRows.length - rows.length : 0
  const kindCount = (k: string) => tabRows.filter((a) => a.kind === k).length
  // Only what is shown can stay selected: changing a filter never acts on hidden rows (as on Findings).
  const shown = rows.filter((r) => selected.has(r.id)).map((r) => r.id)
  const live = useLiveRead(q, INCIDENTS_KEY, shown.length > 0)
  const freshness = <Fresh at={q.dataUpdatedAt} failed={q.isError} onRefresh={() => q.refetch()} />
  // Gmail pattern: the header box selects the page the table shows; a banner then offers every matching incident.
  const [pageIds, setPageIds] = useState<string[] | null>(null)
  const pageAll = pageIds !== null && rows.length > pageIds.length && pageIds.every((id) => selected.has(id))
  const clear = () => { setSelected(new Set()); setPageIds(null) }
  const filtersOn = kind !== 'all' || (tab === 'open' && (onlyUrgent || onlyUnsent))
  const clearFilters = () => { setPageIds(null); const p = new URLSearchParams(params); p.delete('severity'); p.delete('sent'); p.delete('kind'); setParams(p, { replace: true }) }
  const onPage = useCallback((key: string) => setPageIds((p) => (p && p.join(',') !== key ? null : p)), [])
  const ids = (c: Case) => c.items.map((i) => i.id)
  const toggle = (c: Case, on: boolean) => setSelected((s) => { const n = new Set(s); for (const id of ids(c)) { if (on) n.add(id); else n.delete(id) } return n })
  const picked = (c: Case) => { const n = ids(c).filter((id) => selected.has(id)).length; return n === 0 ? false : n === c.items.length ? true : 'indeterminate' as const }
  const pick = (c: Case) => (
    // A click on the box selects; it never opens the incident (the row click does).
    <span onClick={(e) => e.stopPropagation()} className="inline-flex">
      <Checkbox checked={picked(c)} onCheckedChange={(v) => toggle(c, v === true)} aria-label={t('bulk.select', { title: caseTitle(c) })} />
    </span>
  )
  const open = (s: BulkStatus) => (e: MouseEvent<HTMLButtonElement>) => { opener.current = e.currentTarget; setBulk(s) }
  // a row opens the drawer: a case of several on its incidents, one incident on itself (the state is in the URL, so Back closes it)
  const drawerHref = (c: Case) => { const p = new URLSearchParams(params); p.delete('incident'); p.delete('case'); p.set(isGroup(c) ? 'case' : 'incident', c.key); return `?${p}` }
  const openCase = (c: Case) => { const p = new URLSearchParams(params); p.delete('incident'); p.delete('case'); p.set(isGroup(c) ? 'case' : 'incident', c.key); setParams(p, { replace: false, preventScrollReset: true }) }
  const title = (c: Case) => (
    <Link to={drawerHref(c)} preventScrollReset onClick={(e) => e.stopPropagation()} className="line-clamp-2 min-w-0 font-medium text-ink no-underline underline-offset-4 [overflow-wrap:anywhere] hover:underline" title={caseTitle(c)}>{caseTitle(c)}</Link>
  )
  const cardDevices = (c: Case) => {
    const { named, more } = namedDevices(c.devices)
    return [named.map((d) => d.name).join(', '), more ? t('devices.andMore', { count: more }) : ''].filter(Boolean).join(' ')
  }
  const columns: ColumnDef<Case>[] = [
    ...(can && tab === 'open' ? [{ id: 'select', enableSorting: false, header: ({ table }) => {
      const page = table.getRowModel().rows.flatMap((r) => ids(r.original))
      const on = page.filter((id) => selected.has(id)).length
      const set = (v: boolean) => {
        setSelected((s) => { const n = new Set(s); for (const id of page) { if (v) n.add(id); else n.delete(id) } return n })
        setPageIds(v ? page : null)
      }
      if (page.length === 0) return null // No "Select all 0" on an empty page
      return <><Checkbox checked={on === page.length ? true : on > 0 ? 'indeterminate' : false} onCheckedChange={(v) => set(v === true)} aria-label={t('bulk.selectPage', { count: page.length })} /><PageWatch ids={page} onChange={onPage} /></>
    }, cell: ({ row: { original: c } }) => pick(c) } satisfies ColumnDef<Case>] : []),
    { id: 'incident', header: t('incidents.col.incident'), accessorFn: (c) => [caseTitle(c), kindLabel(c), ...c.items.map((i) => i.title), ...c.devices.map((d) => d.name)].join(' '), cell: ({ row: { original: c } }) => (
      <span className="grid min-w-0 gap-0.5">
        <span className="flex min-w-0">{title(c)}</span>
        <Who c={c} />
      </span>
    ) },
    { id: 'severity', header: t('incidents.col.severity'), accessorFn: (c) => severityRank(c.severity), cell: ({ row }) => <SeverityChip severity={row.original.severity} /> },
    // a column that is empty for every row of the view says nothing: no device column when no row names one, no Times when each happened once
    ...(cases.some((c) => c.devices.length) ? [{ id: 'device', header: t('incidents.col.device'), accessorFn: (c) => c.devices.map((d) => d.name).join(', '), cell: ({ row }) => <span className="block w-40 text-meta text-muted"><DeviceNames names={row.original.devices.map((d) => d.name)} /></span> } satisfies ColumnDef<Case>] : []),
    { id: 'status', header: t('incidents.col.status'), accessorFn: (c) => c.status, cell: ({ row: { original: c } }) => <IncidentStatusChip status={c.status} title={c.items[0]!.resolved_reason ?? undefined} /> },
    { id: 'sent', header: t('incidents.col.sent'), enableSorting: false, cell: ({ row }) => <DeliveryLine items={row.original.items} /> },
    ...(cases.some((c) => c.count > 1) ? [{ id: 'count', header: () => <span className="block text-right">{t('incidents.col.count')}</span>, accessorFn: (c) => c.count, cell: ({ row }) => <span className="block text-right text-meta tabular-nums text-muted">{row.original.count.toLocaleString('en-US')}</span> } satisfies ColumnDef<Case>] : []),
    { id: 'seen', header: t('incidents.col.lastSeen'), accessorFn: (c) => c.last_seen, cell: ({ row }) => <span className="whitespace-nowrap text-meta text-muted" title={fmtDateTime(row.original.last_seen)}>{fmtAgo(row.original.last_seen)}</span> },
  ]
  const chips = [
    { value: 'all', label: t('incidents.kf.all'), count: tabRows.filter((a) => !hidden.has(a.kind)).length },
    ...kinds.map((k) => ({ value: k, label: t(`incidents.kf.${k}`), count: kindCount(k) })).filter((o) => o.count > 0 || o.value === kind),
  ]
  const urgentOpen = openRows.filter(urgent).length
  const unsentOpen = openRows.filter((a) => unsent(a)).length
  // nothing open and no filter: one calm empty state says it once (no header line, no zero chips, no count line, no table)
  const calm = tab === 'open' && !filtersOn && rows.length === 0
  const summary = !q.data || calm ? null : (
    <span className="flex flex-wrap items-center gap-x-1.5">
      <span>{fresh === 0 ? t('incidents.titleNone') : t('incidents.title', { count: fresh })}</span>
      {urgentOpen && !(tab === 'open' && onlyUrgent) ? <>·<Link className="link" to={keep('?tab=open&severity=urgent')}>{t('incidents.urgentOpen', { count: urgentOpen })}</Link></> : null}
      {unsentOpen && !(tab === 'open' && onlyUnsent) ? <>·<Link className="link" to={keep('?tab=open&sent=no')}>{t('incidents.unsentOpen', { count: unsentOpen })}</Link></> : null}
    </span>
  )
  const panel = (
    <QueryState query={keepRows(q)}>
      {() => (
        <div ref={live}>
          {noChannel && rows.some((r) => r.not_sent?.reason === 'no_channel') ? (
            // docs/UI.md §0: the channel is set up right here (same form as Settings › Alert channels)
            <Notice tone="warn" title={t('incidents.noChannelTitle')} actions={newChannel.button(t('incidents.setupChannels'))} />
          ) : null}
          {tab === 'open' && can && shown.length > 0 ? (
            <div role="region" aria-label={t('bulk.region')} className="mb-3 flex flex-wrap items-center gap-2 rounded-lg bg-accent-soft px-3 py-2 text-sm ring-1 ring-inset ring-accent/25">
              <span className="font-medium">{t('bulk.selected', { count: shown.length })}</span>
              {shown.length > MAX_BULK_INCIDENTS ? <span className="text-meta text-danger">{t('bulk.tooMany', { max: MAX_BULK_INCIDENTS })}</span> : null}
              <span className="ml-auto flex flex-wrap gap-2">
                <Button size="sm" variant="ghost" onClick={clear}>{t('bulk.clear')}</Button>
                <Button size="sm" disabled={shown.length > MAX_BULK_INCIDENTS} onClick={open('acknowledged')}>{t('detail.acknowledge')}</Button>
                <Button size="sm" variant="primary" disabled={shown.length > MAX_BULK_INCIDENTS} onClick={open('resolved')}>{t('detail.resolve')}</Button>
              </span>
              {pageAll ? (
                <span className="flex basis-full flex-wrap items-center gap-2 text-meta">
                  {shown.length === rows.length ? t('bulk.everySelected', { count: rows.length }) : (
                    <>{t('bulk.pageSelected', { count: pageIds.length })}<Button size="sm" variant="link" onClick={() => setSelected(new Set(rows.map((r) => r.id)))}>{t('bulk.selectEvery', { count: rows.length })}</Button></>
                  )}
                </span>
              ) : null}
            </div>
          ) : null}
          {/* the calm state has no toolbar, and is the one most often left open: it says its age too */}
          {calm ? <div className="mb-2 flex justify-end">{freshness}</div> : null}
          {calm ? (
            <EmptyState art="no-alerts" title={t('incidents.emptyOpenTitle')} info={t(noTraps ? 'incidents.emptyBodyNoTrapsInfo' : 'incidents.emptyBodyInfo')}
              action={<span className="flex flex-wrap items-center justify-center gap-x-4 gap-y-2">
                {noChannel ? newChannel.button(t('incidents.setupChannels')) : null}
                <Link className="link text-sm" to={keep('?tab=resolved')}>{t('incidents.seeResolved')}</Link>
                {leftOut > 0 ? <Link className="link text-sm" to={keep('?kind=every')}>{t('incidents.showLeftOut', { count: leftOut })}</Link> : null}
              </span>}>
              {t(noTraps ? 'incidents.emptyBodyNoTraps' : 'incidents.emptyBody')}
            </EmptyState>
          ) : <DataTable actions={freshness} urlKey="incidents" fillColumn="incident" caption={t('incidents.caption')}
            summary={t(tab === 'open' ? 'incidents.summaryOpen' : 'incidents.summaryResolved', { count: rows.length }) + (cases.length < rows.length ? t('incidents.inCases', { count: cases.length }) : '')}
            toolbar={<>
              <FilterChips label={t('incidents.kindFilter')} value={kind} onChange={(v) => { setParam('kind', v === 'all' ? '' : v); setPageIds(null) }} options={chips} />
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button size="sm" variant="ghost"><ListFilter />{leftOut > 0 ? t('incidents.allKinds.leftOut', { count: leftOut }) : t('incidents.allKinds.button')}</Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="start">
                  <DropdownMenuLabel>{t('incidents.allKinds.label')}</DropdownMenuLabel>
                  {kinds.map((k) => (
                    <DropdownMenuCheckboxItem key={k} checked={!chosenHidden.has(k)} onSelect={(e) => e.preventDefault()} onCheckedChange={(v) => { setShown(k, v === true); setPageIds(null) }}>{t(`incidents.kf.${k}`)}</DropdownMenuCheckboxItem>
                  ))}
                </DropdownMenuContent>
              </DropdownMenu>
              {every ? <Button size="sm" onClick={() => setParam('kind', '')}><X />{t('incidents.allKinds.every')}</Button> : null}
              {tab === 'open' && onlyUrgent ? <Button size="sm" onClick={() => setParam('severity', '')}><X />{t('incidents.clearUrgent')}</Button> : null}
              {tab === 'open' && onlyUnsent ? <Button size="sm" onClick={() => setParam('sent', '')}><X />{t('incidents.clearUnsent')}</Button> : null}
            </>} data={cases} columns={columns} onRowClick={openCase}
            rowTone={(c) => (c.status === 'new' && (c.severity === 'critical' || c.severity === 'high') ? (c.severity === 'critical' ? 'danger' : 'warn') : undefined)} initialSort={[{ id: 'seen', desc: true }]}
            group={tab === 'open' ? { of: (c) => (c.items.some(needsYou) ? 0 : 1), label: (g) => t(g === 0 ? 'incidents.needsYou' : 'incidents.canWait', { count: cases.filter((c) => (c.items.some(needsYou) ? 0 : 1) === g).length }) } : undefined}
            empty={tab === 'open' ? t('incidents.emptyOpenTitle') : t('incidents.emptyResolvedTitle')} filtered={filtersOn} onClearFilters={clearFilters}
            mobileRow={(c) => (
              <div className="flex items-start gap-3" onClick={() => openCase(c)}>
                {can && tab === 'open' ? <span className="pt-0.5">{pick(c)}</span> : null}
                <div className={cn('grid min-w-0 flex-1 gap-1.5')}>
                  <Link to={drawerHref(c)} preventScrollReset onClick={(e) => e.stopPropagation()} className="font-medium text-ink no-underline [overflow-wrap:anywhere]">{caseTitle(c)}</Link>
                  <p className="text-meta text-muted">{kindLabel(c)}{c.devices.length ? ` · ${cardDevices(c)}` : ''}</p>
                  <Who c={c} />
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                    <SeverityChip severity={c.severity} /><IncidentStatusChip status={c.status} /><DeliveryLine items={c.items} />
                    <span className="text-meta text-faint tabular-nums">{t('incidents.times', { count: c.count })} · {fmtAgo(c.last_seen)}</span>
                  </div>
                </div>
              </div>
            )} />}
          <IncidentDrawer cases={cases} setupChannel={noChannel ? newChannel.button(t('incidents.setupChannels')) : undefined} />
        </div>
      )}
    </QueryState>
  )
  return (
    <>
      <PageHeader title={t('common:shell.incidents')} stories={['S-ALERT-3', 'S-UI-1']} info={<><p>{t('incidents.meta')}</p><p>{t('incidents.retention')}</p></>} summary={summary}
        actions={<Segmented<Tab> label={t('tabs.label')} value={tab} onChange={(v) => { clear(); const p = new URLSearchParams(params); if (v === 'open') p.delete('tab'); else p.set('tab', v); setParams(p, { replace: true }) }}
          options={[{ value: 'open', label: openRows.length ? t('tabs.openCount', { count: openRows.length }) : t('tabs.open') }, { value: 'resolved', label: t('tabs.resolved') }]} />} />
      {panel}
      <BulkDialog ids={shown} status={bulk} onOpenChange={(v) => { if (!v) setBulk(null) }} opener={opener} onDone={clear} />
      {newChannel.dialogs}
    </>
  )
}

export default function IncidentsPage() {
  return <RequireModule module="notify" page><Content /></RequireModule>
}
