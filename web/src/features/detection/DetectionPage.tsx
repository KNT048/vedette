import type { ReactNode } from 'react'
import { Link, useSearchParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import { Globe, Radar, ScrollText, ShieldAlert, Waypoints, type LucideIcon } from 'lucide-react'
import { PageHeader, Section } from '@/components/common/PageHeader'
import { DataTable, type ColumnDef } from '@/components/common/DataTable'
import { useListParams } from '@/components/common/listParams'
import { ListToolbar } from '@/components/common/ListParts'
import { FilterChips } from '@/components/common/FilterChips'
import { Fresh, keepRows, useLiveRead } from '@/components/common/Fresh'
import { EmptyState, ErrorState, Loading, QueryState } from '@/components/common/States'
import { StateDot, type StateTone } from '@/components/common/StateDot'
import { CveList, SeverityChip } from '@/components/common/status'
import { Button } from '@/components/ui/button'
import { Segmented } from '@/components/ui/segmented'
import { Select } from '@/components/ui/input'
import { fmtAgo, fmtDateTime, fmtNumber } from '@/lib/format'
import { useInstallKind } from '@/lib/modules'
import { cn } from '@/lib/utils'
import { alertsKey, useAlerts, useOverview } from './api'
import { actionTarget } from './places'
import { AlertLine, DayBars } from './parts'
import { AlertDrawer } from './alertParts'
import { ALERT_SEVERITIES, ALERT_WINDOWS, type Alert, type AlertSort, type AlertWindow, type DetectionKind, type KindCount, type Overview, type Severity, type Watcher, type WatcherState } from './types'

/** A watcher's state as a dot: working, stopped (a person should look), broken, or nothing to watch with. */
export const STATE_TONE: Record<WatcherState | 'watching' | 'quiet' | 'not_set_up', StateTone> = { watching: 'ok', quiet: 'warn', failed: 'danger', not_set_up: 'off', off: 'off', unavailable: 'off' }
/** The incidents each watcher raises (Incidents › that kind); the mirror port's are the bad addresses', counted on that tile. */
const KINDS_OF: Record<Watcher['id'] | 'bad_addresses', DetectionKind[]> = { traps: ['trap'], logs: ['access', 'bad_address', 'log_anomaly'], mirror_port: [], ips_events: ['intrusion'], bad_addresses: ['bad_address'] }

/**
 * Coverage is the health of what watches the network: one tile per sensor with its state, what it raised by day, its last input and
 * its one action, then the intrusion alerts, the one list this page owns. The bad connections are listed in Logs, and what the
 * sensors raised is handled in Incidents.
 */
export default function DetectionPage() {
  const { t } = useTranslation('detection')
  const ov = useOverview()
  const d = ov.data
  return (
    <>
      <PageHeader title={t('common:shell.detection')} stories={['S-IDS-1', 'S-LOG-4', 'S-HP-1']} info={t('meta')} summary={d ? <Summary d={d} /> : null}
        actions={<Button asChild><Link to="/incidents">{t('openIncidents')}</Link></Button>} />
      {ov.error ? <ErrorState error={ov.error} onRetry={() => void ov.refetch()} /> : ov.isPending ? <Loading /> : (
        <>
          <Watchers d={ov.data} />
          {ov.data.watchers.some((w) => w.id === 'ips_events' && w.state !== 'off') ? <Alerts /> : null}
        </>
      )}
      <AlertDrawer />
    </>
  )
}

/** One line: how many sensors watch, how many need a look, and the new unknown devices (no sensor of this page raises them). */
function Summary({ d }: { d: Overview }) {
  const { t } = useTranslation('detection')
  const live = d.watchers.filter((w) => w.state !== 'unavailable')
  const watching = live.filter((w) => w.state === 'watching').length
  const look = live.filter((w) => w.state === 'quiet' || w.state === 'failed').length
  const unknown = d.kinds.find((k) => k.kind === 'unknown_device')
  return (
    <span className="flex flex-wrap items-center gap-x-1.5">
      <span>{t('summary.watching', { count: watching, total: live.length })}</span>
      {look ? <>·<span className="text-warn">{t('summary.look', { count: look })}</span></> : null}
      {unknown && unknown.new > 0 ? <>·<Link className="link" to="/incidents?kind=unknown_device">{t('summary.unknown', { count: unknown.new })}</Link></> : null}
    </span>
  )
}

/** "Bad addresses": the names and addresses your devices reach, matched against the bad-address lists. Only two inputs feed it, the
 *  mirror port (DNS names, TLS and HTTP hosts) and received logs (a firewall or DNS log); the box does not read its own DNS. Its
 *  state is read from those two watchers: watching when one of them is, quiet when one stopped, else what it needs to work. */
export function badAddressRow(watchers: Watcher[], container = false): { state: 'watching' | 'quiet' | 'not_set_up'; sources: ('mirror_port' | 'logs')[]; last: string | null; to: string; dnsGap: string | null } {
  const row = badAddressState(watchers, container)
  // received logs alone see only what their senders log: the names the devices and the box itself look up (DNS) reach the lists only
  // through a mirror port or a DNS server's (or a firewall's DNS) log; the row says so with the step that closes the gap
  const mirror = watchers.find((w) => w.id === 'mirror_port')
  const dnsGap = row.state === 'not_set_up' || row.sources.includes('mirror_port') ? null
    : mirror && (mirror.state === 'watching' || mirror.state === 'quiet') ? null : '/logs?tab=sources&add=source'
  return { ...row, dnsGap }
}

function badAddressState(watchers: Watcher[], container: boolean): { state: 'watching' | 'quiet' | 'not_set_up'; sources: ('mirror_port' | 'logs')[]; last: string | null; to: string } {
  const feeds = watchers.filter((w): w is Watcher & { id: 'mirror_port' | 'logs' } => w.id === 'mirror_port' || w.id === 'logs')
  const watching = feeds.filter((w) => w.state === 'watching')
  const quiet = feeds.filter((w) => w.state === 'quiet')
  const last = feeds.map((w) => w.last_input_at).filter((x): x is string => !!x).sort().at(-1) ?? null
  const logs = feeds.find((w) => w.id === 'logs')
  // what to do when nothing feeds it: a log source is the step every install can take (a mirror port needs a switch that mirrors)
  const to = !logs || logs.state === 'off' ? '/settings/modules#module-logs' : '/logs?tab=sources&add=source'
  if (watching.length) return { state: 'watching', sources: watching.map((w) => w.id), last, to: '/logs?view=bad' }
  if (quiet.length) return { state: 'quiet', sources: quiet.map((w) => w.id), last, to: quiet[0]!.id === 'logs' ? '/logs?tab=sources' : (actionTarget({ id: 'mirror_port', action: 'fix' }, container) ?? '/settings/network#span') }
  return { state: 'not_set_up', sources: [], last, to }
}

/** "7 new incidents" (or "8 incidents") of the kind a sensor raises, linking to them; "No incidents" when it raised none. */
function Raised({ kinds, of }: { kinds: KindCount[]; of: DetectionKind[] }) {
  const { t } = useTranslation('detection')
  const own = kinds.filter((k) => of.includes(k.kind) && k.incidents > 0)
  if (own.length === 0) return <span>{t('raised.none')}</span>
  const fresh = own.reduce((n, k) => n + k.new, 0)
  return <Link to={own.length === 1 ? `/incidents?kind=${own[0]!.kind}` : '/incidents'} className="link">{fresh > 0 ? t('raised.new', { count: fresh }) : t('raised.all', { count: own.reduce((n, k) => n + k.incidents, 0) })}</Link>
}

const ICON: Record<Watcher['id'] | 'bad_addresses', LucideIcon> = { traps: Radar, logs: ScrollText, mirror_port: Waypoints, ips_events: ShieldAlert, bad_addresses: Globe }

/** One sensor as a tile: its name and state, what it raised in 7 days with a bar for each day, one line on its input and when it last
 *  saw something, then its incidents and its one action. A sensor that does not run and raised nothing has no figure: only what it needs. */
function Tile({ id, testId, name, state, count, daily, raised, detail, last, action, className, children }: {
  id: keyof typeof ICON; testId: string; name: string; state: WatcherState; count: number; daily: number[]; raised?: ReactNode
  detail: ReactNode; last: string | null; action: { to: string; label: string } | null; className?: string; children?: ReactNode
}) {
  const { t } = useTranslation('detection')
  const Icon = ICON[id]
  const idle = state === 'not_set_up' || state === 'off' || state === 'unavailable'
  const figure = !idle || count > 0
  const needs = state === 'quiet' || state === 'failed' || state === 'not_set_up'
  return (
    <li data-testid={testId} className={cn('flex min-w-0 flex-col rounded-lg border border-rule bg-surface', className)}>
      <div className="flex flex-1 flex-col gap-2.5 px-4 py-3.5">
        <div className="flex items-center justify-between gap-3">
          <h2 className={cn('flex min-w-0 items-center gap-2 text-sm font-semibold', (state === 'off' || state === 'unavailable') && 'text-muted')}><Icon aria-hidden className="size-4 shrink-0 text-faint" />{name}</h2>
          <StateDot tone={STATE_TONE[state]}><span data-state={state}>{t(`state.${state}`)}</span></StateDot>
        </div>
        {!figure ? null : (
          <div className="flex items-end justify-between gap-4">
            <p className="grid min-w-0 text-meta text-muted">
              <span className="text-display font-semibold text-ink tabular-nums">{fmtNumber(count)}</span>
              <span>{t('watching.raised', { count })}</span>
            </p>
            <DayBars values={daily} name={name} />
          </div>
        )}
        <p className="text-meta text-muted">
          {detail}{idle ? null : <>{' '}<span className="text-faint" title={last ? fmtDateTime(last) : undefined}>{last ? t('watching.last', { when: fmtAgo(last) }) : t('watching.never')}</span></>}
        </p>
        {children}
      </div>
      {!figure && !action ? null : (
        <div className="flex min-h-11 flex-wrap items-center gap-x-3 gap-y-1 border-t border-rule px-4 py-1.5 text-meta text-faint">
          {figure ? raised : null}
          {action ? <span className="ml-auto">{needs || state === 'off' ? <Button asChild size="sm"><Link to={action.to}>{action.label}</Link></Button> : <Link to={action.to} className="link">{action.label}</Link>}</span> : null}
        </div>
      )}
    </li>
  )
}

function Watchers({ d }: { d: Overview }) {
  const { t } = useTranslation('detection')
  const container = useInstallKind() === 'container'
  const bad = badAddressRow(d.watchers, container)
  const names = bad.sources.map((x) => t(`badAddresses.source.${x}`)).join(t('badAddresses.and'))
  return (
    <Section id="watching" label={t('watching.title')}>
      {/* five tiles fill two rows: three, then two wider ones (the bad-address tile says the most); in two columns the last takes a row */}
      <ul aria-label={t('watching.title')} className="grid gap-3 sm:grid-cols-2 xl:grid-cols-6">
        {d.watchers.map((w, i) => {
          const to = actionTarget(w, container)
          return (
            <Tile key={w.id} id={w.id} testId={`watcher-${w.id}`} name={t(`watcher.${w.id}`)} state={w.state} count={w.detections_7d} daily={w.daily_7d}
              detail={w.detail} last={w.last_input_at} className={i < 3 ? 'xl:col-span-2' : 'xl:col-span-3'}
              raised={w.id === 'mirror_port' ? null : <Raised kinds={d.kinds} of={KINDS_OF[w.id]} />}
              action={w.action && to ? { to, label: t(`action.${w.action}.${w.id}`) } : null} />
          )
        })}
        <Tile id="bad_addresses" testId="watcher-bad-addresses" name={t('badAddresses.name')} state={bad.state} count={d.bad_addresses.total} daily={d.bad_addresses.daily_7d}
          detail={t(`badAddresses.${bad.state}`, { sources: names })} last={bad.last} className="sm:col-span-2 xl:col-span-3" 
          raised={<><Raised kinds={d.kinds} of={KINDS_OF.bad_addresses} />{bad.state !== 'watching' && d.bad_addresses.total > 0 ? <Link to="/logs?view=bad" className="link">{t('badAddresses.view')}</Link> : null}</>}
          action={{ to: bad.to, label: t(bad.state === 'watching' ? 'badAddresses.view' : bad.state === 'quiet' ? 'badAddresses.check' : bad.to.startsWith('/settings/modules') ? 'action.turn_on.logs' : 'action.set_up.logs') }}>
          {bad.dnsGap ? (
            <p className="text-meta text-warn" data-testid="bad-addresses-dns-gap">
              {t('badAddresses.dnsGap')} <Link to={bad.dnsGap} className="link">{t('badAddresses.dnsGapAction')}</Link>
            </p>
          ) : null}
        </Tile>
      </ul>
    </Section>
  )
}

const WINDOW_LABEL: Record<AlertWindow, string> = { '24h': 'w24h', '7d': 'w7d', '30d': 'w30d' }

function Alerts() {
  const { t } = useTranslation('detection')
  const list = useListParams('alerts')
  const [params, setParams] = useSearchParams()
  const win = ALERT_WINDOWS.find((w) => w === params.get('alerts.window')) ?? '7d'
  const sort: AlertSort = params.get('alerts.sort') === 'count' ? 'count' : 'last'
  const setParam = (k: 'window' | 'sort', v: string, dflt: string) => setParams((prev) => {
    const p = new URLSearchParams(prev)
    if (v === dflt) p.delete(`alerts.${k}`); else p.set(`alerts.${k}`, v)
    p.delete('alerts.page')
    return p
  }, { replace: true, preventScrollReset: true })
  const size = list.size ?? 25
  const severity: Severity | '' = ALERT_SEVERITIES.find((x) => x === params.get('alerts.severity')) ?? ''
  const query = { window: win, q: list.q, sort, severity, offset: list.page * size, limit: size }
  const q = useAlerts(query, true)
  const live = useLiveRead(q, alertsKey(query))
  const setSeverity = (v: string) => setParams((prev) => {
    const p = new URLSearchParams(prev)
    if (v === 'all') p.delete('alerts.severity'); else p.set('alerts.severity', v)
    p.delete('alerts.page')
    return p
  }, { replace: true, preventScrollReset: true })
  // one URL change for both (two in a row would each start from the same URL and the second would undo the first)
  const clearFilters = () => setParams((prev) => { const p = new URLSearchParams(prev); for (const k of ['q', 'page', 'severity']) p.delete(`alerts.${k}`); return p }, { replace: true, preventScrollReset: true })
  const counts = q.data?.by_severity
  // only the severities the range has (and the chosen one), each with its count
  const severities = [
    { value: 'all' as const, label: t('alerts.allSeverities'), count: counts ? ALERT_SEVERITIES.reduce((n, x) => n + counts[x], 0) : undefined },
    ...ALERT_SEVERITIES.filter((x) => x === severity || (counts?.[x] ?? 0) > 0).map((x) => ({ value: x, label: t(`common:severity.${x}`), count: counts?.[x] })),
  ]
  const href = (a: Alert) => { const p = new URLSearchParams(params); p.set('alert', a.id); return `?${p}` }
  const openAlert = (a: Alert) => { const p = new URLSearchParams(params); p.set('alert', a.id); setParams(p, { preventScrollReset: true }) }
  const title = (a: Alert) => <Link to={href(a)} preventScrollReset onClick={(e) => e.stopPropagation()} title={a.signature} className="block min-w-0 truncate font-medium text-ink no-underline underline-offset-4 hover:underline">{a.signature}</Link>
  const columns: ColumnDef<Alert>[] = [
    { id: 'signature', header: t('alerts.col.signature'), cell: ({ row: { original: a } }) => (
      <span className="grid min-w-0">{title(a)}{a.cves.length ? <CveList label={t('alerts.cvesOf', { signature: a.signature })} items={a.cves.map((cve) => ({ cve }))} /> : <span className="text-caption text-faint">{t('alerts.noCve')}</span>}</span>
    ) },
    { id: 'severity', header: t('alerts.col.severity'), cell: ({ row }) => <SeverityChip severity={row.original.severity} /> },
    { id: 'flow', header: t('alerts.col.flow'), cell: ({ row: { original: a } }) => <AlertLine a={a} nowrap /> },
    { id: 'handling', header: t('alerts.col.handling'), cell: ({ row: { original: a } }) => (
      <span className="grid text-meta">
        {a.incident ? <StateDot tone={a.incident.status === 'new' ? 'warn' : a.incident.status === 'acknowledged' ? 'accent' : 'ok'}>{t('alerts.incident', { status: t(`incidentStatus.${a.incident.status}`) })}</StateDot> : <span className="text-faint">{t('alerts.noIncident')}</span>}
        {a.findings.length ? <span className="text-caption text-faint">{t('alerts.findings', { count: a.findings.length })}</span> : null}
      </span>
    ) },
    { id: 'count', header: () => <span className="block text-right">{t('alerts.col.count')}</span>, cell: ({ row }) => <span className="block text-right text-meta text-muted tabular-nums">{fmtNumber(row.original.count)}</span> },
    { id: 'seen', header: t('alerts.col.seen'), cell: ({ row }) => <span className="whitespace-nowrap text-meta text-muted" title={fmtDateTime(row.original.last_seen)}>{fmtAgo(row.original.last_seen)}</span> },
  ]
  return (
    <Section id="alerts" title={t('alerts.title')} description={t('alerts.description')}>
      <div ref={live} className="grid gap-3">
        <ListToolbar search={{ value: list.q, onChange: (v) => list.set({ q: v, page: 0 }), label: t('alerts.search') }}
          actions={<Fresh at={q.dataUpdatedAt} failed={q.isError} onRefresh={() => q.refetch()} />}>
          <Segmented label={t('alerts.window')} value={win} onChange={(v) => setParam('window', v, '7d')} options={ALERT_WINDOWS.map((w) => ({ value: w, label: t(`alerts.${WINDOW_LABEL[w]}`) }))} />
          <Select className="w-full sm:w-auto" aria-label={t('alerts.sortLabel')} value={sort} onChange={(e) => setParam('sort', e.target.value, 'last')}>
            <option value="last">{t('alerts.sortLast')}</option>
            <option value="count">{t('alerts.sortCount')}</option>
          </Select>
        </ListToolbar>
        {severities.length > 2 || severity ? <FilterChips label={t('alerts.severityFilter')} value={severity || 'all'} onChange={setSeverity} options={severities} /> : null}
        <QueryState query={keepRows(q)}>
          {(d) => d.total === 0 && !list.q && !severity ? <EmptyState title={t('alerts.empty')} /> : (
            <DataTable settling={q.isPlaceholderData} caption={t('alerts.caption')} data={d.items} columns={columns} pageSize={25} urlKey="alerts" server={{ total: d.total, list }} fillColumn="signature"
              filtered={!!list.q || !!severity} onClearFilters={clearFilters}
              summary={t('alerts.summary', { count: d.total })}
              rowTone={(a) => (a.severity === 'critical' ? 'danger' : undefined)}
              onRowClick={openAlert}
              mobileRow={(a) => (
                <div className="grid gap-1" onClick={() => openAlert(a)}>
                  <Link to={href(a)} preventScrollReset onClick={(e) => e.stopPropagation()} className="font-medium text-ink no-underline [overflow-wrap:anywhere]">{a.signature}</Link>
                  <span className="flex flex-wrap items-center gap-x-3 gap-y-1"><SeverityChip severity={a.severity} /><AlertLine a={a} /></span>
                  <span className="text-caption text-faint">{t('alerts.mobileLine', { count: a.count, time: fmtAgo(a.last_seen) })}</span>
                </div>
              )} />
          )}
        </QueryState>
      </div>
    </Section>
  )
}
