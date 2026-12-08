import { Link, useSearchParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import { PageHeader, Section } from '@/components/common/PageHeader'
import { Card } from '@/components/common/Card'
import { DataTable, type ColumnDef } from '@/components/common/DataTable'
import { useListParams } from '@/components/common/listParams'
import { ListRow, ListToolbar, RowList } from '@/components/common/ListParts'
import { EmptyState, ErrorState, Loading, QueryState } from '@/components/common/States'
import { StateDot, type StateTone } from '@/components/common/StateDot'
import { CveList, SeverityChip } from '@/components/common/status'
import { Button } from '@/components/ui/button'
import { Segmented } from '@/components/ui/segmented'
import { Select } from '@/components/ui/input'
import { fmtAgo, fmtDateTime, fmtNumber } from '@/lib/format'
import { useInstallKind } from '@/lib/modules'
import { useAlerts, useOverview } from './api'
import { actionTarget } from './places'
import { AlertLine, DeviceLink } from './parts'
import { AlertDrawer } from './alertParts'
import { ALERT_WINDOWS, type Alert, type AlertSort, type AlertWindow, type DetectionKind, type KindCount, type Overview, type Watcher, type WatcherState } from './types'

/** A watcher's state as a dot: working, stopped (a person should look), broken, or nothing to watch with. */
export const STATE_TONE: Record<WatcherState | 'watching' | 'quiet' | 'not_set_up', StateTone> = { watching: 'ok', quiet: 'warn', failed: 'danger', not_set_up: 'off', off: 'off', unavailable: 'off' }
/** The incidents each watcher raises (Incidents › that kind). */
const KIND_OF: Record<Watcher['id'] | 'bad_addresses', DetectionKind> = { traps: 'trap', logs: 'log_anomaly', mirror_port: 'bad_address', ips_events: 'intrusion', bad_addresses: 'bad_address' }

/**
 * Intrusion detection is the health of what watches the network: each sensor with its state, its last input, what it raised and its
 * one action, then the evidence of the two that the page owns (the latest bad addresses on the mirror port, the intrusion alerts).
 * What they raised is handled in Incidents.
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
          <Watchers watchers={ov.data.watchers} kinds={ov.data.kinds} />
          <MirrorHits hits={ov.data.mirror_port_hits} />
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

/** "7 new incidents" (or "8 incidents") of the kind a sensor raises, linking to them; nothing when it raised none. */
function Raised({ k }: { k: KindCount | undefined }) {
  const { t } = useTranslation('detection')
  if (!k || k.incidents === 0) return null
  return <Link to={`/incidents?kind=${k.kind}`} className="link">{k.new > 0 ? t('raised.new', { count: k.new }) : t('raised.all', { count: k.incidents })}</Link>
}

function Watchers({ watchers, kinds }: { watchers: Watcher[]; kinds: KindCount[] }) {
  const { t } = useTranslation('detection')
  const container = useInstallKind() === 'container'
  const bad = badAddressRow(watchers, container)
  const names = bad.sources.map((x) => t(`badAddresses.source.${x}`)).join(t('badAddresses.and'))
  const logsOff = bad.to.startsWith('/settings/modules')
  const kind = (id: keyof typeof KIND_OF) => kinds.find((k) => k.kind === KIND_OF[id])
  const action = (to: string, label: string, primary: boolean) => <Button asChild size="sm" variant={primary ? 'primary' : 'secondary'}><Link to={to}>{label}</Link></Button>
  const last = (at: string | null) => (at ? <span title={fmtDateTime(at)}>{t('watching.last', { when: fmtAgo(at) })}</span> : t('watching.never'))
  return (
    <Section id="watching" title={t('watching.title')} description={t('watching.description')}>
      <Card flush>
        <RowList flush label={t('watching.title')}>
          {[...watchers.map((w) => {
            const to = actionTarget(w, container)
            const needs = w.state === 'quiet' || w.state === 'failed' || w.state === 'not_set_up'
            return (
              <ListRow key={w.id} testId={`watcher-${w.id}`} title={t(`watcher.${w.id}`)} off={w.state === 'off' || w.state === 'unavailable'}
                badges={<StateDot tone={STATE_TONE[w.state]}><span data-state={w.state}>{t(`state.${w.state}`)}</span></StateDot>}
                meta={[w.detail, w.state === 'unavailable' || w.state === 'not_set_up' || w.state === 'off' ? null : <>{last(w.last_input_at)}<span aria-hidden>·</span><span>{t('watching.raised', { count: w.detections_7d })}</span>{w.id === 'mirror_port' ? null : <Raised k={kind(w.id)} />}</>]}
                actions={w.action && to ? action(to, t(`action.${w.action}.${w.id}`), needs) : null} />
            )
          }),
          <ListRow key="bad-addresses" testId="watcher-bad-addresses" title={t('badAddresses.name')}
            badges={<StateDot tone={STATE_TONE[bad.state]}><span data-state={bad.state}>{t(`state.${bad.state}`)}</span></StateDot>}
            meta={[t(`badAddresses.${bad.state}`, { sources: names }), bad.state === 'not_set_up' ? null : <>{last(bad.last)}<Raised k={kind('bad_addresses')} /></>]}
            actions={action(bad.to, t(bad.state === 'watching' ? 'badAddresses.view' : bad.state === 'quiet' ? 'badAddresses.check' : logsOff ? 'action.turn_on.logs' : 'action.set_up.logs'), bad.state !== 'watching')}>
            {bad.dnsGap ? (
              <p className="text-meta text-warn" data-testid="bad-addresses-dns-gap">
                {t('badAddresses.dnsGap')} <Link to={bad.dnsGap} className="link">{t('badAddresses.dnsGapAction')}</Link>
              </p>
            ) : null}
          </ListRow>]}
        </RowList>
      </Card>
    </Section>
  )
}

function MirrorHits({ hits }: { hits: Overview['mirror_port_hits'] }) {
  const { t } = useTranslation('detection')
  if (hits.total === 0) return null
  return (
    <Section id="mirror-hits" title={t('mirror.title', { count: hits.total })} description={t('mirror.description')} actions={<Link to="/logs?view=bad" className="link text-meta">{t('mirror.all')}</Link>}>
      <Card flush>
        <RowList flush label={t('mirror.title', { count: hits.total })}>
          {hits.latest.map((h) => (
            <div key={`${h.ts}-${h.src_ip}-${h.dest}`} className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5 text-sm">
              <span className="min-w-0 font-medium"><DeviceLink device={h.device} ip={h.src_ip} /><span aria-hidden className="text-faint"> → </span><span className="[overflow-wrap:anywhere]">{h.dest}</span></span>
              <span className="text-meta text-faint">{t(`via.${h.seen_via}`)} · {h.feeds.join(', ')}</span>
              <span className="ml-auto text-meta text-faint" title={fmtDateTime(h.ts)}>{fmtAgo(h.ts)}</span>
            </div>
          ))}
        </RowList>
      </Card>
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
  const q = useAlerts({ window: win, q: list.q, sort, offset: list.page * size, limit: size }, true)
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
      <div className="grid gap-3">
        <ListToolbar search={{ value: list.q, onChange: (v) => list.set({ q: v, page: 0 }), label: t('alerts.search') }}>
          <Segmented label={t('alerts.window')} value={win} onChange={(v) => setParam('window', v, '7d')} options={ALERT_WINDOWS.map((w) => ({ value: w, label: t(`alerts.${WINDOW_LABEL[w]}`) }))} />
          <Select className="w-full sm:w-auto" aria-label={t('alerts.sortLabel')} value={sort} onChange={(e) => setParam('sort', e.target.value, 'last')}>
            <option value="last">{t('alerts.sortLast')}</option>
            <option value="count">{t('alerts.sortCount')}</option>
          </Select>
        </ListToolbar>
        <QueryState query={q}>
          {(d) => d.total === 0 && !list.q ? <EmptyState title={t('alerts.empty')} /> : (
            <DataTable caption={t('alerts.caption')} data={d.items} columns={columns} pageSize={25} urlKey="alerts" server={{ total: d.total, list }} fillColumn="signature"
              filtered={!!list.q} onClearFilters={() => list.set({ q: '', page: 0 })}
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
