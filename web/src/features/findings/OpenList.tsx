// Findings › Open (S-MIT-1, S-TIER-1): every open finding in one list, grouped by fix (the default: what the person changes, as
// Defender's and Tenable's remediation views do) or by device, with the same fix row and CVE row in both. The list is cut into
// urgency sections, so urgency is said once in words and each row carries only its glyph; the filter chips above it carry their
// counts. A fix opens onto its CVEs: the first few, then "Show all", read from the server page by page as the person asks (a fix with
// hundreds of CVEs costs one request until then). A CVE row opens the finding's drawer. Under each fix: its advisory, what the AI found
// and "Close these"; a CVE the vendor lists only on other hardware than the device's model is tagged, and its device's such findings
// that are not exploited are offered "Not relevant" at once (OtherHardware.tsx). The server groups, orders and pages (GET
// /findings/fixes, GET /findings/devices). A public target of External exposure (an IP address or a domain) is one device of the
// list: its exploited CVEs proved by a scan are its findings, in the same fix and CVE rows, closed from here (the box hands the handling
// to External exposure); its name leads to its target page.
import { Fragment, useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { ChevronDown, Search, ShieldCheck, X } from 'lucide-react'
import { FilterChips, type FilterChip } from '@/components/common/FilterChips'
import { CveRow, DeviceRow, FixRow, ListActions, ListFoot, ListHead, ListSection, ListSkeleton, ListTable, ShowMore } from '@/components/common/ListTable'
import { ListToolbar } from '@/components/common/ListParts'
import { EmptyState, QueryState } from '@/components/common/States'
import { Tag } from '@/components/common/Tag'
import { TextLink } from '@/components/common/TextLink'
import { Button } from '@/components/ui/button'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { useCan } from '@/lib/session'
import { cn } from '@/lib/utils'
import { OPEN_FINDING_STATUSES, type OpenFindingStatus } from '@/lib/statusCodes'
import { usePossibleSame } from '@/features/inventory/api'
import { kindLabel } from '@/lib/deviceTypes'
import { useModuleEnabled } from '@/lib/modules'
import { BackgroundLoadNote, DataReadinessCard, NoFindingsYet, useStillLoading } from '@/features/feeds/DataReadiness'
import { Settling } from '@/components/common/Settling'
import { useAllPossible, useDeviceCards, useDevicePages, useFixPages, useFixRows, useOverview, usePossibleCounts } from './api'
import { NOT_DECIDED } from './Possible'
import { statusesOf, type SeverityBand } from './StatusFilter'
import { PAGE_DEFAULT } from './contract'
import { AiFoundCount } from './FoundByAi'
import { HandleDialog } from './HandleDialog'
import { NotAdded, NotAddedMark } from './NotAdded'
import { OtherHardwareDevice, OtherHardwareLine, OtherHardwareTag, type Handling } from './OtherHardware'
import { rowOrder } from './order'
import { asAsset, deviceIcon, deviceLink, endedName, ExternalTag, FixLink, OlderCount, OlderTag, RansomwareTag, RestTag, shortLine, useFixTitle, usePublicKind, ReadByAiTag } from './parts'
import { useStepWords } from './rest'
import { when } from './sections'
import { fmtDate } from '@/lib/format'
import type { CveRow as Row, DeviceCard, DeviceRef, FixBlock, FixCard, PossibleCounts, SeverityCounts } from './types'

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
/** Rows of several blocks (a fix over several devices) in the lists' one order (rowOrder): status, EPSS, the newer CVE, severity. */
const byUrgency = (a: Item, b: Item) => rowOrder(a.row, b.row)
const fmt = (n: number) => n.toLocaleString('en-US')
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

/** `severity`: one band of Home's "By severity" ('' or absent: every one). */
export type OpenState = { group: Grouping; status: string; q: string; device: string; severity?: SeverityBand | '' }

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
  const { group, status, q, device, severity = '' } = state
  const byDevice = group === 'device' || !!device // one device's findings read as that device
  const overview = useOverview(!device).data?.open
  const own = useDeviceCards({ device }, { offset: 0, limit: 1 }, !!device).data?.items[0]
  const counts = device ? own?.counts : overview?.by_status
  const total = device ? own?.findings : overview?.findings
  const filtered = !!(q || status || severity)
  // the counts beside the statuses are of every severity: under one they would be wrong, so none is shown
  const shown = (n: number | undefined) => (severity ? undefined : n)
  // the most urgent first, All last
  const chips: FilterChip<string>[] = [
    ...OPEN_FINDING_STATUSES.filter((s) => (counts?.[s] ?? 0) > 0 || status === s).map((s) => ({
      value: s, label: t(`common:findingStatus.${s}`), count: shown(counts?.[s]), title: t(`common:findingStatus.meaning.${s}`), exploited: s === 'under_attack' || s === 'exploited',
    })),
    { value: 'all', label: t('open.all'), count: shown(total) },
  ]
  // several statuses at once come from an alert's link: one chip, first and pressed, holds them all until another is picked
  const several = statusesOf(status)
  if (several.length > 1) {
    const names = new Intl.ListFormat(i18n.language, { type: 'disjunction' }).format(several.map((s) => t(`common:findingStatus.${s}`)))
    chips.unshift({ value: status, label: names, count: shown(counts ? several.reduce((n, s) => n + (counts[s] ?? 0), 0) : undefined), exploited: several.some((s) => s === 'under_attack' || s === 'exploited') })
  }
  const [handling, setHandling] = useState<Handling | null>(null)
  return (
    <div className="grid gap-3">
      <DataReadinessCard />
      <BackgroundLoadNote />
      {/* External exposure off: the public addresses are not checked (not on one device's list) */}
      {device ? null : <ExposureOff />}
      {/* the device's own page: its CVEs the vendor lists only on other hardware, from every open finding whatever the filter shows */}
      {onPage && own ? <OtherHardwareDevice device={own.device} rows={own.blocks.flatMap((b) => b.findings)} onHandle={setHandling} /> : null}
      <ListToolbar label={t('open.filters')} searchEnd search={{ value: q, onChange: (v) => set({ q: v }), label: t('open.search'), placeholder: t('open.searchPlaceholder') }}>
        <FilterChips label={t('open.filter')} value={pending ? '' : status || 'all'} onChange={(v) => set({ status: v })} options={chips} />
        {device && !onPage ? (
          <Button size="sm" variant="ghost" onClick={() => set({ device: '' })} aria-label={t('open.clearDeviceOf', { device: deviceName ?? own?.device.name ?? t('byDevice.thisDevice') })}>
            <X />{t('open.onlyDevice', { device: deviceName ?? own?.device.name ?? t('byDevice.thisDevice') })}
          </Button>
        ) : null}
        {severity ? (
          <Button size="sm" variant="ghost" onClick={() => set({ severity: '' })} aria-label={t('open.clearSeverityOf', { band: t(`open.band.${severity}`) })}>
            <X />{t('open.onlySeverity', { band: t(`open.band.${severity}`) })}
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

/** External exposure off: one quiet line above the list, with the way to turn it on for an admin, since the public addresses are not
 *  checked and so are in no count. Nothing while it is on. */
function ExposureOff() {
  const { t } = useTranslation('findings')
  const on = useModuleEnabled('exposure')
  const admin = useCan('admin')
  if (on !== false) return null
  return (
    <p data-testid="external-off" className="text-meta text-muted">
      {t('external.off')}{admin ? <>{' '}<TextLink to="/settings/modules#module-exposure">{t('external.turnOn')}</TextLink></> : null}
    </p>
  )
}

/** Opened groups: every group starts closed; the person opens what they want to read. */
function useOpenSet() {
  const [open, setOpen] = useState<Set<string>>(new Set())
  const toggle = (k: string) => setOpen((s) => { const n = new Set(s); if (n.has(k)) n.delete(k); else n.add(k); return n })
  return { isOpen: (k: string) => open.has(k), toggle }
}

type Ended = PossibleCounts['support_ended'][number]

function ByFixList({ state, set, filtered, activeId, onOpen, onHandle }: ListProps) {
  const { t } = useTranslation('findings')
  const pages = useFixPages({ q: state.q, status: state.status, severity: state.severity }, FIX_PAGE)
  const cards = useMemo(() => pages.data?.pages.flatMap((p) => p.items) ?? [], [pages.data])
  const total = pages.data?.pages[0]?.total ?? 0
  const rest = Math.min(FIX_PAGE, total - cards.length)
  const { isOpen, toggle } = useOpenSet()
  const pairs = usePossibleSame().data?.items // decoration only: without it (module off, no right) no device says "possibly the same"
  // the CVEs an update covers, by that update's fix key (read only when a count says there are some, and not under a search or filter)
  const counts = usePossibleCounts(undefined).data
  const deferred = counts?.deferred ?? 0
  const covered = useAllPossible({}, !filtered && deferred > 0).data?.items
  const coveredBy = useMemo(() => {
    const m = new Map<string, number>()
    for (const r of covered ?? []) if (r.deferred?.fix_key) m.set(r.deferred.fix_key, (m.get(r.deferred.fix_key) ?? 0) + 1)
    return m
  }, [covered])
  return (
    <QueryState query={pages}>
      {() => (<Settling busy={pages.isPlaceholderData}>
        {total === 0 ? <Empty filtered={filtered} clear={() => set({ q: '', status: 'all', severity: '' })} /> : (
        <ListTable label={t('open.byFix')}>
          <ListHead first={t('open.colFix')} count={t('open.colCount')} />
          {cards.map((c, i) => (
            <Fragment key={c.fix.key}>
              {i === 0 || cards[i - 1]!.status !== c.status ? <ListSection status={c.status} /> : null}
              <FixCardRow card={c} state={state} open={isOpen(c.fix.key)} onToggle={() => toggle(c.fix.key)} activeId={activeId} onOpen={onOpen} onHandle={onHandle} pairs={pairs} covered={coveredBy.get(c.fix.key) ?? 0} ended={counts?.support_ended} />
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
      </Settling>)}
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

function FixCardRow({ card, state, open, onToggle, activeId, onOpen, onHandle, pairs, covered, ended }: {
  card: FixCard; state: OpenState; open: boolean; onToggle: () => void; activeId: string; onOpen: (id: string) => void; onHandle: (h: Handling) => void
  pairs?: { a: { id: string; name: string }; b: { id: string; name: string } }[]; covered: number; ended?: Ended[]
}) {
  const { t } = useTranslation('findings')
  const title = useFixTitle()(card.fix, null)
  // the release is on another release line than a device runs: said on the row itself, the details when it opens
  const installed = [useInstalled()(card.items.map((d) => d.software?.version ?? '')), card.items.some((d) => d.line_change) ? t('byFix.otherLine') : '',
    card.cause_rest ? t('byFix.causeRest') : ''].filter(Boolean).join(' · ')
  const devices = [...new Map(card.items.map((d) => [d.device.id, d.device])).values()]
  return (
    <FixRow title={title} note={installed} tag={card.items.some((d) => d.device.public) ? <ExternalTag /> : undefined} status={card.status} severity={worst(card.severity)} devices={devices.map((d) => d.name)}
      deviceMark={<NotAddedMark devices={devices} />} count={card.findings} open={open} onToggle={onToggle}>
      <FixCardBody card={card} title={title} state={state} activeId={activeId} onOpen={onOpen} onHandle={onHandle} pairs={pairs} covered={covered} ended={ended} />
    </FixRow>
  )
}

/** The CVE rows of a fix that is open, from its devices' cards, then what acts on the whole fix. */
function FixCardBody({ card, title, state, activeId, onOpen, onHandle, pairs, covered, ended }: {
  card: FixCard; title: string; state: OpenState; activeId: string; onOpen: (id: string) => void; onHandle: (h: Handling) => void
  pairs?: { a: { id: string; name: string }; b: { id: string; name: string } }[]; covered: number; ended?: Ended[]
}) {
  const { t } = useTranslation('findings')
  // the programs of this fix whose release line is out of support on a device it covers
  const past = (ended ?? []).filter((e) => e.devices.some((d) => card.items.some((x) => x.device.id === d.device.id && x.software?.id === d.software.id)))
  const words = useStepWords()
  const ids = useMemo(() => [...new Set(card.items.map((d) => d.device.id))], [card.items])
  // a device of this fix nobody added yet: its Add device and Ignore, as By device offers them (the row's mark says how many)
  const waiting = useMemo(() => [...new Map(card.items.filter((d) => !d.device.added && !d.device.ignored && !d.device.public).map((d) => [d.device.id, d.device])).values()], [card.items])
  const rows = useFixRows(ids, { q: state.q, status: state.status, severity: state.severity })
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
      {waiting.map((d) => (
        <ListActions key={d.id} className="border-t-0">
          {card.devices > 1 ? <span className="text-sm text-ink">{d.name}</span> : null}
          <NotAdded asset={asAsset(d)} findings={card.items.filter((x) => x.device.id === d.id).reduce((n, x) => n + x.findings, 0)} />
        </ListActions>
      ))}
      <ListActions>
        <HandleFix title={title} blocks={blocks} state={state} onHandle={onHandle} />
        {/* the fix's devices are read page by page: until all are, the line counts the devices shown */}
        <OtherHardwareLine groups={blocks.map(({ device, block }) => ({ device, rows: block.findings }))} onHandle={onHandle} partial={rows.hasNextPage} />
        <FixLink fix={card.fix} cve={card.cause} />
        <AiFoundCount count={card.ai_found} community={card.community_found} />
        <ReadByAiTag count={card.read_by_ai ?? 0} />
        {card.findings > 1 || card.cause_rest ? <span>{t(card.cause_rest ? 'byFix.becauseRest' : 'byDevice.cause', { cve: card.cause })}</span> : null}
        <OlderCount count={card.older} />
        {/* the undecided CVEs of these devices' software that this update already covers: part of the fix, listed under Maybe affected */}
        {covered ? <Link to={NOT_DECIDED} className="link" data-testid="fix-covered">{t('possible.covered.more', { count: covered })}</Link> : null}
        {/* an update does not bring the support back: install it, then move */}
        {past.map((e) => (
          <span key={`ended-${e.software}|${e.line}`} data-testid="fix-support-ended">
            {e.ended ? t('byFix.supportEnded', { software: endedName(e), day: fmtDate(e.ended) }) : t('byFix.unsupported', { software: endedName(e) })}
          </span>
        ))}
        {/* what the step's release does not fix on each device, and a release on another line than the device runs: said once, here */}
        {card.items.filter((d) => d.rest.length || d.line_change).map((d) => (
          <span key={`rest-${d.device.id}/${d.software?.id ?? ''}`} className="[overflow-wrap:anywhere]" data-testid="step-rest">
            {card.devices > 1 ? `${d.device.name}: ` : ''}{[d.line_change ? words.lineChange(card.fix, d.software?.version) : '', words.line(card.fix, d.rest, d.findings)].filter(Boolean).join(' ')}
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
          {i.row.ransomware ? <RansomwareTag /> : null}
          {i.row.other_hardware ? <OtherHardwareTag hw={i.row.other_hardware} cve={i.row.cve} /> : null}
          {i.row.rest_fix ? <RestTag step={i.block.fix} fix={i.row.rest_fix} /> : null}
          {i.row.verification.read_by_ai ? <ReadByAiTag /> : null}
          {i.row.older ? <OlderTag /> : null}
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
function HandleFix({ title, blocks: all, state, onHandle }: { title: string; blocks: { device: DeviceRef; block: FixBlock }[]; state: OpenState; onHandle: (h: Handling) => void }) {
  const { t } = useTranslation('findings')
  const can = useCan('operator')
  const need = can ? undefined : t('common:needRole', { role: t('common:role.operator') })
  // closing a step closes what its release fixes: the rows of its rest stay open (each closes from its own row), so the line's next
  // step names them; a block whose rows the list shows are all rest has nothing to close here
  const handling = (device: DeviceRef, block: FixBlock): Handling => ({
    device, fix: block.fix.key, software: block.software?.id ?? null, complete: !state.q && !state.status && !state.severity,
    rows: block.findings.filter((f) => !f.rest_fix).map((f) => ({ id: f.id, cve: f.cve, severity: f.severity, status: f.status })),
  })
  const blocks = all.filter(({ block }) => block.findings.some((f) => !f.rest_fix))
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
            <span className="text-caption text-faint tabular-nums">{fmt(block.findings.filter((f) => !f.rest_fix).length)}</span>
          </DropdownMenuItem>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

function ByDeviceList({ state, set, filtered, activeId, onOpen, onHandle, own = false }: ListProps & { own?: boolean }) {
  const { t } = useTranslation('findings')
  const pages = useDevicePages({ q: state.q, status: state.status, severity: state.severity, device: state.device }, PAGE_DEFAULT)
  const cards = useMemo(() => pages.data?.pages.flatMap((p) => p.items) ?? [], [pages.data])
  const total = pages.data?.pages[0]?.total ?? 0
  const rest = Math.min(PAGE_DEFAULT, total - cards.length)
  const { isOpen, toggle } = useOpenSet()
  return (
    <QueryState query={pages}>
      {() => (<Settling busy={pages.isPlaceholderData}>
        {total === 0 ? <Empty filtered={filtered || (!!state.device && !own)} clear={() => set({ q: '', status: 'all', severity: '', ...(own ? {} : { device: '' }) })} /> : (
        <ListTable label={t('open.byDevice')} devices={false}>
          <ListHead first={own ? t('open.colFix') : t('open.colDevice')} devices="" count={t('open.colCount')} />
          {cards.map((c) => <DeviceGroup key={c.device.id} card={c} state={state} isOpen={isOpen} toggle={toggle} activeId={activeId} onOpen={onOpen} onHandle={onHandle} own={own} />)}
          {pages.hasNextPage && rest > 0 ? (
            <ListFoot>
              <Button size="sm" busy={pages.isFetchingNextPage} busyLabel={t('common:loading')} onClick={() => void pages.fetchNextPage()}>{t('open.moreDevices', { count: rest })}</Button>
              <span className="tabular-nums">{t('open.devicesShown', { shown: fmt(cards.length), total: fmt(total) })}</span>
            </ListFoot>
          ) : null}
        </ListTable>
        )}
      </Settling>)}
    </QueryState>
  )
}

/** One device: a summary row (its name, kind, address, worst urgency and severity, its fix count and first fix, its CVEs) that opens
 *  onto its fix rows, each opening onto its CVE rows. A device nobody added says so, with Add device and Ignore first inside. A public
 *  target says what it is ("Public IP", "Public domain under example.com") where a device says its kind, and its name leads to its
 *  target page; it is never added or ignored. */
function DeviceGroup({ card, state, isOpen, toggle, activeId, onOpen, onHandle, own = false }: {
  card: DeviceCard; state: OpenState; isOpen: (k: string) => boolean; toggle: (k: string) => void; activeId: string; onOpen: (id: string) => void; onHandle: (h: Handling) => void; own?: boolean
}) {
  const { t } = useTranslation('findings')
  const title = useFixTitle()
  const publicKind = usePublicKind()
  const d = card.device
  const code = card.status?.code
  const blocks = [...card.blocks.filter((b) => !waits(b)), ...card.blocks.filter(waits)]
  const severity = worst(blocks.reduce((a, b) => ({ critical: a.critical + b.severity.critical, high: a.high + b.severity.high, medium: a.medium + b.severity.medium, low: a.low + b.severity.low, none: a.none + b.severity.none, unscored: a.unscored + b.severity.unscored }),
    { critical: 0, high: 0, medium: 0, low: 0, none: 0, unscored: 0 }))
  const first = blocks[0]
  const note = t('open.deviceNote', { count: blocks.length, fix: first ? title(first.fix, null) : '' })
  const notAdded = !d.added && !d.ignored && !d.public
  const findings = blocks.flatMap((b) => b.findings)
  const key = `device:${d.id}`
  const rows = blocks.map((b) => {
    const k = `${d.id}/${b.fix.key}/${b.software?.id ?? ''}`
    return <BlockRow key={k} device={d} block={b} twice={blocks.filter((x) => x.fix.key === b.fix.key).length > 1} state={state} open={isOpen(k)} onToggle={() => toggle(k)} activeId={activeId} onOpen={onOpen} onHandle={onHandle} />
  })
  // on the device's own page the page names the device (and asks to add it): its fix rows only
  if (own) return <>{rows}</>
  return (
    <DeviceRow icon={deviceIcon(d)} name={d.name} to={deviceLink(d)} kind={publicKind(d) ?? kindLabel(d.kind)} address={d.public ? null : d.ip}
      status={code && isOpenStatus(code) ? code : undefined} severity={severity} count={card.findings} note={note}
      tags={notAdded ? <Tag>{t('notAdded.chip')}</Tag> : d.public ? <ExternalTag /> : null}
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
  const words = useStepWords()
  const installed = [useInstalled()(sw?.version ? [twice ? shortLine(sw.name, sw.version) : sw.version] : []), block.line_change ? t('byFix.otherLine') : '',
    block.cause_rest ? t('byFix.causeRest') : ''].filter(Boolean).join(' · ')
  const items = useMemo(() => block.findings.map((row) => ({ row, device, block })), [block, device])
  const notes = [block.line_change ? words.lineChange(block.fix, sw?.version) : '', words.line(block.fix, block.rest, block.findings.length)].filter(Boolean).join(' ')
  return (
    <FixRow title={title} tag={device.public ? <ExternalTag /> : undefined} note={twice && sw ? <span title={[sw.name, sw.version].filter(Boolean).join(' ')}>{installed}</span> : installed} status={block.status} severity={top(block)} count={block.findings.length} open={open} onToggle={onToggle}>
      <CveRows items={items} total={items.length} withDevice={false} activeId={activeId} onOpen={onOpen} />
      <ListActions>
        <HandleFix title={title} blocks={[{ device, block }]} state={state} onHandle={onHandle} />
        <FixLink fix={block.fix} cve={block.cause} />
        <AiFoundCount count={block.ai_found} community={block.community_found} />
        <ReadByAiTag count={block.read_by_ai ?? 0} />
        {block.findings.length > 1 || block.cause_rest ? <span>{t(block.cause_rest ? 'byFix.becauseRest' : 'byDevice.cause', { cve: block.cause })}</span> : null}
        <OlderCount count={block.older} />
        {notes ? <span className="[overflow-wrap:anywhere]" data-testid="step-rest">{notes}</span> : null}
      </ListActions>
    </FixRow>
  )
}
