// Findings › Open (S-MIT-1, S-TIER-1): every open finding in one list, grouped by fix (the default: what the person changes, as
// Defender's and Tenable's remediation views do) or by device, with the same fix row and CVE row in both. The list is cut into
// urgency sections, so urgency is said once in words and each row carries only its glyph; the filter chips above it carry their
// counts. A fix opens onto its CVEs: the first few, then "Show all", read from the server page by page as the person asks (a fix with
// hundreds of CVEs costs one request until then). A CVE row opens the finding's drawer. Under each fix: its advisory, what the AI found
// and "Close these"; a CVE the vendor lists only on other hardware than the device's model is tagged, and its device's such findings
// that are not exploited are offered "Not relevant" at once (OtherHardware.tsx). The server groups, orders and pages (GET
// /findings/fixes, GET /findings/devices). The exploited vulnerabilities
// External exposure found on the public addresses join the list as groups of their own in the Exploited section (External.tsx).
import { Fragment, useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { ChevronDown, Search, ShieldCheck, X } from 'lucide-react'
import { FilterChips, type FilterChip } from '@/components/common/FilterChips'
import { CveRow, DeviceRow, FixRow, ListActions, ListFoot, ListHead, ListSection, ListSkeleton, ListTable, ShowMore } from '@/components/common/ListTable'
import { ListToolbar } from '@/components/common/ListParts'
import { EmptyState, ErrorState, QueryState } from '@/components/common/States'
import { Tag } from '@/components/common/Tag'
import { TextLink } from '@/components/common/TextLink'
import { Button } from '@/components/ui/button'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { useCan } from '@/lib/session'
import { cn } from '@/lib/utils'
import { OPEN_FINDING_STATUSES, type OpenFindingStatus } from '@/lib/statusCodes'
import { usePossibleSame } from '@/features/inventory/api'
import { kindIcon } from '@/features/inventory/kinds'
import { kindLabel } from '@/lib/deviceTypes'
import { BackgroundLoadNote, DataReadinessCard, NoFindingsYet, useStillLoading } from '@/features/feeds/DataReadiness'
import { useAllPossible, useDeviceCards, useDevicePages, useFixPages, useFixRows, useOverview, usePossibleCounts } from './api'
import { NOT_DECIDED } from './Possible'
import { statusesOf } from './StatusFilter'
import { PAGE_DEFAULT } from './contract'
import { AiFoundCount } from './FoundByAi'
import { HandleDialog } from './HandleDialog'
import { NotAdded } from './NotAdded'
import { OtherHardwareDevice, OtherHardwareLine, OtherHardwareTag, type Handling } from './OtherHardware'
import { byIssueFix, byTarget, ExternalOff, IssueFixRow, TargetGroupRow, useExternal } from './External'
import { asAsset, FixLink, shortLine, useFixTitle } from './parts'
import { when } from './sections'
import type { CveRow as Row, DeviceCard, DeviceRef, FixBlock, FixCard, SeverityCounts } from './types'

export type Grouping = 'fix' | 'device'
/** One CVE on one device under one fix: what a CVE row shows. */
type Item = { row: Row; device: DeviceRef; block: FixBlock }

const TOP = 6 // CVE rows a fix shows before "Show all"
/** The height of 1 to 6 CVE rows (36 px each) and the actions line (40 px) under them. */
const LOADING_HEIGHT = ['', 'h-19', 'h-28', 'h-37', 'h-46', 'h-55', 'h-64']
const STEP = 50 // and then at a time
const FIX_PAGE = 30
const BANDS = ['critical', 'high', 'medium', 'low', 'none'] as const
const worst = (s: SeverityCounts) => BANDS.find((b) => s[b] > 0) ?? null
/** The worst severity of a block with its highest score (its rows are loaded with it). */
const top = (b: FixBlock) => { const band = worst(b.severity); const score = Math.max(-1, ...b.findings.map((f) => f.severity?.score ?? -1)); return band ? { band, score: score >= 0 ? score : null } : null }
const isOpenStatus = (s: string): s is OpenFindingStatus => (OPEN_FINDING_STATUSES as readonly string[]).includes(s)
const layer = (s: string) => { const i = (OPEN_FINDING_STATUSES as readonly string[]).indexOf(s); return i < 0 ? 9 : i }
const byUrgency = (a: Item, b: Item) => layer(a.row.status) - layer(b.row.status) || (b.row.severity?.score ?? -1) - (a.row.severity?.score ?? -1) || a.row.cve.localeCompare(b.row.cve)
const fmt = (n: number) => n.toLocaleString('en-US')
/** The devices' groups (ordered by urgency) with the public addresses' groups in the Exploited section: the ones with strong evidence
 *  at its head, after the devices under attack; the ones that may be a false alarm at its end, before the next layer. */
function placeExternal<L, E extends { items: { strong: boolean }[] }>(lan: L[], statusOf: (l: L) => string, ext: E[]) {
  const at = (from: number) => { const i = lan.findIndex((l) => layer(statusOf(l)) >= from); return i < 0 ? lan.length : i }
  const head = at(1)
  const tail = Math.max(head, at(2))
  const strong = (g: E) => g.items.some((i) => i.strong)
  const own = (xs: L[]) => xs.map((item) => ({ kind: 'lan' as const, item }))
  const theirs = (xs: E[]) => xs.map((item) => ({ kind: 'ext' as const, item }))
  return [...own(lan.slice(0, head)), ...theirs(ext.filter(strong)), ...own(lan.slice(head, tail)), ...theirs(ext.filter((g) => !strong(g))), ...own(lan.slice(tail))]
}
const listOf = (xs: string[]) => new Intl.ListFormat('en', { type: 'conjunction' }).format(xs)
/** A line the vendor has no fix for yet, at the least urgent status: nothing to install, so it waits after the device's updates. */
const waits = (b: FixBlock) => b.fix.kind === 'none_yet' && b.status === 'update_recommended'

/** Why a CVE is at its urgency, in a few words: the source and the day ("CISA KEV, 11 Feb 2026"), or the rule of layer 4; who read
 *  the vendor's statement when an AI did. */
function useNote() {
  const { t } = useTranslation('findings')
  return (r: Row) => {
    const x = r.urgency.reasons.find((y) => y.layer === r.urgency.layer) ?? r.urgency.reasons[0]
    const why = !x ? '' : x.source === 'cvss' ? (x.detail ?? x.name) : `${x.name}, ${when(x.date)}`
    const ai = r.ai ? t(r.community ? 'review.community' : 'foundByAi.chip') : ''
    return [ai, why].filter(Boolean).join(' · ')
  }
}

export type OpenState = { group: Grouping; status: string; q: string; device: string }

export function OpenList({ state: asked, set, activeId, onOpen, deviceName, pending = false, own: onPage = false }: {
  state: OpenState; set: (patch: Partial<OpenState>) => void; activeId: string; onOpen: (id: string) => void; deviceName?: string
  /** The list on the device's own page (`state.device` set): its fix rows without the device's row, and no "Only <device>" chip. */
  own?: boolean
  /** The default filter waits for the counts: the list waits with it, so it never loads twice. */
  pending?: boolean
}) {
  const { t, i18n } = useTranslation('findings')
  // `status` "all" (the All chip) asks the server for every status
  const state = { ...asked, status: asked.status === 'all' ? '' : asked.status }
  const { group, status, q, device } = state
  const byDevice = group === 'device' || !!device // one device's findings read as that device
  const counted = useOverview(!device).data
  const overview = counted?.open
  // the public addresses' exploited issues sit under the Exploited chip: it stays while there are some, its count the devices' own
  const external = !device && !!counted?.public?.exploited
  const own = useDeviceCards({ device }, { offset: 0, limit: 1 }, !!device).data?.items[0]
  const counts = device ? own?.counts : overview?.by_status
  const total = device ? own?.findings : overview?.findings
  const filtered = !!(q || status)
  // the most urgent first, All last
  const chips: FilterChip<string>[] = [
    ...OPEN_FINDING_STATUSES.filter((s) => (counts?.[s] ?? 0) > 0 || status === s || (s === 'exploited' && external)).map((s) => ({
      value: s, label: t(`common:findingStatus.${s}`), count: counts?.[s], title: t(`common:findingStatus.meaning.${s}`), exploited: s === 'under_attack' || s === 'exploited',
    })),
    { value: 'all', label: t('open.all'), count: total },
  ]
  // several statuses at once come from an alert's link: one chip, first and pressed, holds them all until another is picked
  const several = statusesOf(status)
  if (several.length > 1) {
    const names = new Intl.ListFormat(i18n.language, { type: 'disjunction' }).format(several.map((s) => t(`common:findingStatus.${s}`)))
    chips.unshift({ value: status, label: names, count: counts ? several.reduce((n, s) => n + (counts[s] ?? 0), 0) : undefined, exploited: several.some((s) => s === 'under_attack' || s === 'exploited') })
  }
  const [handling, setHandling] = useState<Handling | null>(null)
  return (
    <div className="grid gap-3">
      <DataReadinessCard />
      <BackgroundLoadNote />
      {/* External exposure off: the public addresses are not checked (not on one device's list) */}
      {device ? null : <ExternalOff />}
      {/* the device's own page: its CVEs the vendor lists only on other hardware, from every open finding whatever the filter shows */}
      {onPage && own ? <OtherHardwareDevice device={own.device} rows={own.blocks.flatMap((b) => b.findings)} onHandle={setHandling} /> : null}
      <ListToolbar label={t('open.filters')} searchEnd search={{ value: q, onChange: (v) => set({ q: v }), label: t('open.search'), placeholder: t('open.searchPlaceholder') }}>
        <FilterChips label={t('open.filter')} value={pending ? '' : status || 'all'} onChange={(v) => set({ status: v })} options={chips} />
        {device && !onPage ? (
          <Button size="sm" variant="ghost" onClick={() => set({ device: '' })} aria-label={t('open.clearDeviceOf', { device: deviceName ?? own?.device.name ?? t('byDevice.thisDevice') })}>
            <X />{t('open.onlyDevice', { device: deviceName ?? own?.device.name ?? t('byDevice.thisDevice') })}
          </Button>
        ) : null}
      </ListToolbar>
      {pending ? <ListSkeleton /> : byDevice ? <ByDeviceList state={state} set={set} filtered={filtered} activeId={activeId} onOpen={onOpen} onHandle={setHandling} own={onPage} />
        : <ByFixList state={state} set={set} filtered={filtered} activeId={activeId} onOpen={onOpen} onHandle={setHandling} />}
      {handling ? <HandleDialog {...handling} onClose={() => setHandling(null)} /> : null}
    </div>
  )
}

type ListProps = { state: OpenState; set: (patch: Partial<OpenState>) => void; filtered: boolean; activeId: string; onOpen: (id: string) => void; onHandle: (h: Handling) => void }

/** Nothing open: the whole box (with where to add devices and scan), or the filter's (with Clear filters), or nothing concluded yet. */
function Empty({ filtered, clear }: { filtered: boolean; clear: () => void }) {
  const { t } = useTranslation('findings')
  const loading = useStillLoading() === true // the data findings need is still loading: an empty list concludes nothing yet
  if (filtered) return <EmptyState icon={Search} title={t('open.noMatch')} action={<Button size="sm" onClick={clear}>{t('open.clear')}</Button>}>{t('open.noMatchBody')}</EmptyState>
  if (loading) return <NoFindingsYet />
  return (
    <EmptyState icon={ShieldCheck} title={t('byDevice.empty')}
      action={<span className="flex flex-wrap justify-center gap-x-4 gap-y-2 text-sm"><TextLink to="/devices">{t('emptyDevices')}</TextLink><TextLink to="/scans">{t('emptyScan')}</TextLink></span>}>
      {t('byDevice.emptyBody')}
    </EmptyState>
  )
}

/** Opened groups: every group starts closed; the person opens what they want to read. */
function useOpenSet() {
  const [open, setOpen] = useState<Set<string>>(new Set())
  const toggle = (k: string) => setOpen((s) => { const n = new Set(s); if (n.has(k)) n.delete(k); else n.add(k); return n })
  return { isOpen: (k: string) => open.has(k), toggle }
}

function ByFixList({ state, set, filtered, activeId, onOpen, onHandle }: ListProps) {
  const { t } = useTranslation('findings')
  const pages = useFixPages({ q: state.q, status: state.status }, FIX_PAGE)
  const cards = useMemo(() => pages.data?.pages.flatMap((p) => p.items) ?? [], [pages.data])
  const total = pages.data?.pages[0]?.total ?? 0
  const rest = Math.min(FIX_PAGE, total - cards.length)
  const { isOpen, toggle } = useOpenSet()
  const ext = useExternal(state)
  const groups = useMemo(() => byIssueFix(ext.items), [ext.items])
  const rows = placeExternal(cards, (c) => c.status, groups)
  const statusOf = (r: (typeof rows)[number]) => (r.kind === 'lan' ? r.item.status : 'exploited')
  const pairs = usePossibleSame().data?.items // decoration only: without it (module off, no right) no device says "possibly the same"
  // the CVEs an update covers, by that update's fix key (read only when a count says there are some, and not under a search or filter)
  const deferred = usePossibleCounts(undefined, !filtered).data?.deferred ?? 0
  const covered = useAllPossible({}, !filtered && deferred > 0).data?.items
  const coveredBy = useMemo(() => {
    const m = new Map<string, number>()
    for (const r of covered ?? []) if (r.deferred?.fix_key) m.set(r.deferred.fix_key, (m.get(r.deferred.fix_key) ?? 0) + 1)
    return m
  }, [covered])
  return (
    <QueryState query={{ data: pages.data, error: pages.error, isPending: pages.isPending || ext.pending, refetch: pages.refetch }}>
      {() => (<>
        {ext.error ? <ErrorState error={ext.error} onRetry={ext.refetch} /> : null}
        {total === 0 && !groups.length ? (ext.error ? null : <Empty filtered={filtered} clear={() => set({ q: '', status: 'all' })} />) : (
        <ListTable label={t('open.byFix')}>
          <ListHead first={t('open.colFix')} count={t('open.colCount')} />
          {rows.map((r, i) => (
            <Fragment key={r.kind === 'lan' ? r.item.fix.key : r.item.key}>
              {i === 0 || statusOf(rows[i - 1]!) !== statusOf(r) ? <ListSection status={statusOf(r)} /> : null}
              {r.kind === 'ext' ? <IssueFixRow group={r.item} open={isOpen(r.item.key)} onToggle={() => toggle(r.item.key)} />
                : <FixCardRow card={r.item} state={state} open={isOpen(r.item.fix.key)} onToggle={() => toggle(r.item.fix.key)} activeId={activeId} onOpen={onOpen} onHandle={onHandle} pairs={pairs} covered={coveredBy.get(r.item.fix.key) ?? 0} />}
            </Fragment>
          ))}
          {pages.hasNextPage && rest > 0 ? (
            <ListFoot>
              <Button size="sm" busy={pages.isFetchingNextPage} busyLabel={t('common:loading')} onClick={() => void pages.fetchNextPage()}>{t('open.moreFixes', { count: rest })}</Button>
              <span className="tabular-nums">{t('open.fixesShown', { shown: fmt(cards.length), total: fmt(total) })}</span>
            </ListFoot>
          ) : null}
        </ListTable>
        )}
      </>)}
    </QueryState>
  )
}

/** "10.2 installed", "10.2, 10.2p1 installed", "7.0, 7.1 and 2 more installed". */
function useInstalled() {
  const { t } = useTranslation('findings')
  return (versions: string[]) => {
    const vs = [...new Set(versions.filter(Boolean))]
    if (!vs.length) return ''
    return vs.length <= 2 ? t('open.installed', { versions: vs.join(', ') }) : t('open.installedMore', { versions: vs.slice(0, 2).join(', '), count: vs.length - 2 })
  }
}

function FixCardRow({ card, state, open, onToggle, activeId, onOpen, onHandle, pairs, covered }: {
  card: FixCard; state: OpenState; open: boolean; onToggle: () => void; activeId: string; onOpen: (id: string) => void; onHandle: (h: Handling) => void
  pairs?: { a: { id: string; name: string }; b: { id: string; name: string } }[]; covered: number
}) {
  const title = useFixTitle()(card.fix, null)
  const installed = useInstalled()(card.items.map((d) => d.software?.version ?? ''))
  return (
    <FixRow title={title} note={installed} status={card.status} severity={worst(card.severity)} devices={[...new Map(card.items.map((d) => [d.device.id, d.device.name])).values()]} count={card.findings} open={open} onToggle={onToggle}>
      <FixCardBody card={card} title={title} state={state} activeId={activeId} onOpen={onOpen} onHandle={onHandle} pairs={pairs} covered={covered} />
    </FixRow>
  )
}

/** The CVE rows of a fix that is open, from its devices' cards, then what acts on the whole fix. */
function FixCardBody({ card, title, state, activeId, onOpen, onHandle, pairs, covered }: {
  card: FixCard; title: string; state: OpenState; activeId: string; onOpen: (id: string) => void; onHandle: (h: Handling) => void
  pairs?: { a: { id: string; name: string }; b: { id: string; name: string } }[]; covered: number
}) {
  const { t } = useTranslation('findings')
  const ids = useMemo(() => [...new Set(card.items.map((d) => d.device.id))], [card.items])
  const rows = useFixRows(ids, { q: state.q, status: state.status })
  const lines = useMemo(() => new Set(card.items.map((d) => `${d.device.id}/${d.software?.id ?? ''}`)), [card.items])
  const blocks = useMemo(() => (rows.data?.pages ?? []).flatMap((p) => p.items).flatMap((c) =>
    c.blocks.filter((b) => b.fix.key === card.fix.key && lines.has(`${c.device.id}/${b.software?.id ?? ''}`)).map((b) => ({ device: c.device, block: b }))), [rows.data, card.fix.key, lines])
  const items = useMemo(() => blocks.flatMap(({ device, block }) => block.findings.map((row) => ({ row, device, block }))).sort(byUrgency), [blocks])
  const same = useMemo(() => {
    const names = new Map(card.items.map((d) => [d.device.id, d.device.name]))
    return (pairs ?? []).filter((p) => p.a.id !== p.b.id && names.has(p.a.id) && names.has(p.b.id))
  }, [pairs, card.items])
  // the rows it waits for, in their own height (the first few, Show all, the actions line): nothing below moves when they arrive, so a
  // click aimed at the next fix lands on it
  if (rows.isPending) return <div className={cn('overflow-hidden', LOADING_HEIGHT[Math.min(TOP, card.findings)], card.findings > TOP && 'pb-9.5')}><ListSkeleton rows={Math.min(TOP, card.findings)} /></div>
  return (
    <>
      <CveRows items={items} total={card.findings} withDevice={card.devices > 1} activeId={activeId} onOpen={onOpen}
        more={rows.hasNextPage ? () => void rows.fetchNextPage() : undefined} />
      <ListActions>
        <HandleFix title={title} blocks={blocks} state={state} onHandle={onHandle} />
        {/* the fix's devices are read page by page: until all are, the line counts the devices shown */}
        <OtherHardwareLine groups={blocks.map(({ device, block }) => ({ device, rows: block.findings }))} onHandle={onHandle} partial={rows.hasNextPage} />
        <FixLink fix={card.fix} cve={card.cause} />
        <AiFoundCount count={card.ai_found} community={card.community_found} />
        {card.findings > 1 ? <span>{t('byDevice.cause', { cve: card.cause })}</span> : null}
        {/* the undecided CVEs of these devices' software that this update already covers: part of the fix, listed under Maybe affected */}
        {covered ? <Link to={NOT_DECIDED} className="link" data-testid="fix-covered">{t('possible.covered.more', { count: covered })}</Link> : null}
        {card.items.filter((d) => d.others.length).map((d) => (
          <span key={`others-${d.device.id}/${d.software?.id ?? ''}`} className="[overflow-wrap:anywhere]">
            {card.devices > 1 ? `${d.device.name}: ` : ''}{t('byFix.otherSteps', { count: d.others.length, product: d.others[0]!.product, fixes: listOf(d.others.map((o) => o.version ?? t(o.kind === 'none_yet' ? 'byFix.otherNoneYet' : 'byFix.otherAdvisory'))) })}
          </span>
        ))}
        {same.map((p) => (
          <Link key={`${p.a.id}/${p.b.id}`} to={`/devices/${encodeURIComponent(p.a.id)}#possible-same`} className="link">{t('open.sameMachine', { a: p.a.name, b: p.b.name })}</Link>
        ))}
      </ListActions>
    </>
  )
}

/** The CVE rows of one group: the first few, then "Show all N" and 50 more at a time; `more` reads the next devices when the rows
 *  shown reach the rows loaded. */
function CveRows({ items, total, withDevice, activeId, onOpen, more }: { items: Item[]; total: number; withDevice: boolean; activeId: string; onOpen: (id: string) => void; more?: () => void }) {
  const note = useNote()
  const [shown, setShown] = useState(TOP)
  // a group on several software lines of a device (Java 8 and Java 21) lists a CVE once per line: the device column then names the
  // line ("Java 21.0.7"), after the device when the group spans devices, so two rows of one CVE never look the same
  const lines = useMemo(() => new Set(items.map((i) => `${i.device.id}/${i.block.software?.id ?? ''}`)).size > new Set(items.map((i) => i.device.id)).size, [items])
  // the line in a few characters that tell the rows apart ("Java 8.0.4910", "Temurin 21.0.7"); its full name is the hover text; two
  // lines that would read the same keep their full names
  const short = useMemo(() => {
    const m = new Map<string, string>()
    if (!lines) return m
    const sw = [...new Map(items.flatMap((i) => (i.block.software ? [[i.block.software.id, i.block.software] as const] : []))).values()]
    const labels = sw.map((x) => shortLine(x.name, x.version))
    sw.forEach((x, k) => m.set(x.id, labels.indexOf(labels[k]!) === labels.lastIndexOf(labels[k]!) ? labels[k]! : [x.name, x.version].filter(Boolean).join(' ')))
    return m
  }, [items, lines])
  const place = (i: Item) => {
    const sw = lines ? i.block.software : null
    const label = [withDevice ? i.device.name : '', sw ? short.get(sw.id) ?? '' : ''].filter(Boolean).join(' · ') || undefined
    const full = [withDevice ? i.device.name : '', sw ? [sw.name, sw.version].filter(Boolean).join(' ') : ''].filter(Boolean).join(' · ') || undefined
    return { label, full }
  }
  useEffect(() => { if (more && shown > items.length) more() }, [more, shown, items.length])
  return (
    <>
      {items.slice(0, shown).map((i) => (
        <CveRow key={i.row.id} cve={i.row.cve} note={note(i.row)} status={isOpenStatus(i.row.status) ? i.row.status : 'update_recommended'} severity={i.row.severity}
          device={place(i).label} deviceTitle={place(i).full} active={i.row.id === activeId} onOpen={() => onOpen(i.row.id)}>
          {i.row.other_hardware ? <OtherHardwareTag hw={i.row.other_hardware} cve={i.row.cve} /> : null}
        </CveRow>
      ))}
      {total > TOP ? (
        <ShowMore shown={Math.min(shown, total)} total={total} expanded={shown > TOP} step={STEP}
          onAll={() => setShown(TOP + STEP)} onMore={() => setShown((n) => n + STEP)} onFewer={() => setShown(TOP)} />
      ) : null}
    </>
  )
}

/** "Close these" for a fix: one device, one dialog; several devices, a menu of them (the dialog acts on one device). */
function HandleFix({ title, blocks, state, onHandle }: { title: string; blocks: { device: DeviceRef; block: FixBlock }[]; state: OpenState; onHandle: (h: Handling) => void }) {
  const { t } = useTranslation('findings')
  const can = useCan('operator')
  const need = can ? undefined : t('common:needRole', { role: t('common:role.operator') })
  const handling = (device: DeviceRef, block: FixBlock): Handling => ({
    device, fix: block.fix.key, software: block.software?.id ?? null, complete: !state.q && !state.status,
    rows: block.findings.map((f) => ({ id: f.id, cve: f.cve, severity: f.severity, status: f.status })),
  })
  if (!blocks.length) return null
  if (blocks.length === 1) {
    const { device, block } = blocks[0]!
    return <Button size="sm" disabled={!can} title={need} aria-label={t('byDevice.handleBlockOf', { fix: title, device: device.name })} onClick={() => onHandle(handling(device, block))}>{t('open.handle')}</Button>
  }
  const twice = (id: string) => blocks.filter((b) => b.device.id === id).length > 1
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button size="sm" disabled={!can} title={need}>{t('open.handleOn')}<ChevronDown aria-hidden /></Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="start" className="max-h-80 overflow-y-auto">
        {blocks.map(({ device, block }) => (
          <DropdownMenuItem key={`${device.id}/${block.software?.id ?? ''}`} aria-label={t('byFix.handleOf', { fix: title, device: device.name })} onSelect={() => onHandle(handling(device, block))}>
            <span className="min-w-0 flex-1 truncate">{device.name}{twice(device.id) && block.software ? ` · ${block.software.name}` : ''}</span>
            <span className="text-caption text-faint tabular-nums">{fmt(block.findings.length)}</span>
          </DropdownMenuItem>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

function ByDeviceList({ state, set, filtered, activeId, onOpen, onHandle, own = false }: ListProps & { own?: boolean }) {
  const { t } = useTranslation('findings')
  const pages = useDevicePages({ q: state.q, status: state.status, device: state.device }, PAGE_DEFAULT)
  const cards = useMemo(() => pages.data?.pages.flatMap((p) => p.items) ?? [], [pages.data])
  const total = pages.data?.pages[0]?.total ?? 0
  const rest = Math.min(PAGE_DEFAULT, total - cards.length)
  const { isOpen, toggle } = useOpenSet()
  const ext = useExternal(state) // none on one device's list
  const targets = useMemo(() => byTarget(ext.items), [ext.items])
  // each public target as a device, in the devices' exploited ones: the strong first, the ones that may be a false alarm last
  const rows = placeExternal(cards, (c) => c.status?.code ?? '', targets)
  return (
    <QueryState query={{ data: pages.data, error: pages.error, isPending: pages.isPending || ext.pending, refetch: pages.refetch }}>
      {() => (<>
        {ext.error ? <ErrorState error={ext.error} onRetry={ext.refetch} /> : null}
        {total === 0 && !targets.length ? (ext.error ? null : <Empty filtered={filtered || (!!state.device && !own)} clear={() => set({ q: '', status: 'all', ...(own ? {} : { device: '' }) })} />) : (
        <ListTable label={t('open.byDevice')} devices={false}>
          <ListHead first={own ? t('open.colFix') : t('open.colDevice')} devices="" count={t('open.colCount')} />
          {rows.map((r) => r.kind === 'ext' ? <TargetGroupRow key={r.item.key} group={r.item} open={isOpen(r.item.key)} onToggle={() => toggle(r.item.key)} />
            : <DeviceGroup key={r.item.device.id} card={r.item} state={state} isOpen={isOpen} toggle={toggle} activeId={activeId} onOpen={onOpen} onHandle={onHandle} own={own} />)}
          {pages.hasNextPage && rest > 0 ? (
            <ListFoot>
              <Button size="sm" busy={pages.isFetchingNextPage} busyLabel={t('common:loading')} onClick={() => void pages.fetchNextPage()}>{t('open.moreDevices', { count: rest })}</Button>
              <span className="tabular-nums">{t('open.devicesShown', { shown: fmt(cards.length), total: fmt(total) })}</span>
            </ListFoot>
          ) : null}
        </ListTable>
        )}
      </>)}
    </QueryState>
  )
}

/** One device: a summary row (its name, kind, address, worst urgency and severity, its fix count and first fix, its CVEs) that opens
 *  onto its fix rows, each opening onto its CVE rows. A device nobody added says so, with Add device and Ignore first inside. */
function DeviceGroup({ card, state, isOpen, toggle, activeId, onOpen, onHandle, own = false }: {
  card: DeviceCard; state: OpenState; isOpen: (k: string) => boolean; toggle: (k: string) => void; activeId: string; onOpen: (id: string) => void; onHandle: (h: Handling) => void; own?: boolean
}) {
  const { t } = useTranslation('findings')
  const title = useFixTitle()
  const d = card.device
  const code = card.status?.code
  const blocks = [...card.blocks.filter((b) => !waits(b)), ...card.blocks.filter(waits)]
  const severity = worst(blocks.reduce((a, b) => ({ critical: a.critical + b.severity.critical, high: a.high + b.severity.high, medium: a.medium + b.severity.medium, low: a.low + b.severity.low, none: a.none + b.severity.none, unscored: a.unscored + b.severity.unscored }),
    { critical: 0, high: 0, medium: 0, low: 0, none: 0, unscored: 0 }))
  const first = blocks[0]
  const note = t('open.deviceNote', { count: blocks.length, fix: first ? title(first.fix, null) : '' })
  const notAdded = !d.added && !d.ignored
  const findings = blocks.flatMap((b) => b.findings)
  const key = `device:${d.id}`
  const rows = blocks.map((b) => {
    const k = `${d.id}/${b.fix.key}/${b.software?.id ?? ''}`
    return <BlockRow key={k} device={d} block={b} twice={blocks.filter((x) => x.fix.key === b.fix.key).length > 1} state={state} open={isOpen(k)} onToggle={() => toggle(k)} activeId={activeId} onOpen={onOpen} onHandle={onHandle} />
  })
  // on the device's own page the page names the device (and asks to add it): its fix rows only
  if (own) return <>{rows}</>
  return (
    <DeviceRow icon={kindIcon(d.kind)} name={d.name} to={`/devices/${encodeURIComponent(d.id)}`} kind={kindLabel(d.kind)} address={d.ip}
      status={code && isOpenStatus(code) ? code : undefined} severity={severity} count={card.findings} note={note}
      tags={notAdded ? <Tag>{t('notAdded.chip')}</Tag> : null}
      open={isOpen(key)} onToggle={() => toggle(key)} toggleLabel={t('byDevice.toggle', { device: d.name })}>
      {notAdded ? <ListActions className="border-t-0"><NotAdded asset={asAsset(d)} findings={card.findings} /></ListActions> : null}
      <OtherHardwareLine bar groups={[{ device: d, rows: findings }]} onHandle={onHandle} />
      {rows}
    </DeviceRow>
  )
}

/** One fix of a device. `twice`: the same fix is on another software line of the device too (Java 8 and Java 21), so the note names
 *  the line ("Temurin 21.0.7 installed") and the two rows never read the same. */
function BlockRow({ device, block, twice = false, state, open, onToggle, activeId, onOpen, onHandle }: {
  device: DeviceRef; block: FixBlock; twice?: boolean; state: OpenState; open: boolean; onToggle: () => void; activeId: string; onOpen: (id: string) => void; onHandle: (h: Handling) => void
}) {
  const { t } = useTranslation('findings')
  const title = useFixTitle()(block.fix, null)
  const sw = block.software
  const installed = useInstalled()(sw?.version ? [twice ? shortLine(sw.name, sw.version) : sw.version] : [])
  const items = useMemo(() => block.findings.map((row) => ({ row, device, block })), [block, device])
  return (
    <FixRow title={title} note={twice && sw ? <span title={[sw.name, sw.version].filter(Boolean).join(' ')}>{installed}</span> : installed} status={block.status} severity={top(block)} count={block.findings.length} open={open} onToggle={onToggle}>
      <CveRows items={items} total={items.length} withDevice={false} activeId={activeId} onOpen={onOpen} />
      <ListActions>
        <HandleFix title={title} blocks={[{ device, block }]} state={state} onHandle={onHandle} />
        <FixLink fix={block.fix} cve={block.cause} />
        <AiFoundCount count={block.ai_found} community={block.community_found} />
        {block.findings.length > 1 ? <span>{t('byDevice.cause', { cve: block.cause })}</span> : null}
      </ListActions>
    </FixRow>
  )
}
