import { createElement, useDeferredValue, useEffect, useMemo, useRef, useState } from 'react'
import { Link, Navigate, useNavigate, useSearchParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import { appliedSourceWords, firstApplied, NotConfirmed } from './AppliedLine'
import { toast } from 'sonner'
import { Download, GitMerge, MoreHorizontal, Plus, Settings2 } from 'lucide-react'
import { slotComponents } from '@/app/feature'
import { PageHeader } from '@/components/common/PageHeader'
import { InactiveButton } from '@/components/common/ActionPopover'
import { InfoTip } from '@/components/common/InfoTip'
import { PageTabs } from '@/components/common/PageFrame'
import { ListSummary, RowTitle } from '@/components/common/ListParts'
import { DataTable, type ColumnDef } from '@/components/common/DataTable'
import { groupState, useRowSelection } from '@/components/common/Selection'
import { Slot } from '@/components/common/Slot'
import { EmptyState, ModuleOff, QueryState, RequireModule } from '@/components/common/States'
import { Chip } from '@/components/common/StatusChip'
import { Tooltip } from '@/components/ui/tooltip'
import { hasToken, TokenSearch, type TokenChip } from '@/components/common/TokenSearch'
import { DownloadButton } from '@/components/common/DownloadButton'
import { Button, buttonVariants } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { fmtDate, fmtDateTime, fmtRelative } from '@/lib/format'
import { useCan } from '@/lib/session'
import { cn } from '@/lib/utils'
import { categoryLabel, categoryOf, kindLabel } from '@/lib/deviceTypes'
import { AddDialog, METHODS, type Method } from './AddDialog'
import { usePossibleSame, useDevices, useDevicesWhere, useSettings, useSoftwareMatches } from './api'
import { deviceKeys, feedsOfRow, filterDevices, fromOldUrl, matchSoftware, scanValues, SOURCE_WORDS, SOURCES, softwareMatches, softwareValues, type SameIds, type ScanIds, type SoftwareMatches } from './deviceQuery'
import { kindIcon, shownKind } from './kinds'
import { cardVendor, declaredSoftwareOnly, makerModel, namedByApplied, nameOf, neverSeen } from './nameOf'
import { RiskMarker, riskRank } from './RiskMarker'
import { PendingPanel } from './PendingPanel'
import { IgnoredPanel } from './IgnoreDevice'
import { SameChip } from './SameDevice'
import { MergeFlow, type MergeStart } from './MergeDialog'
import { MERGE_MAX_FROM, type Suggestion } from './mergeLogic'
import { SnmpNotices } from './SnmpCard'
import type { DeviceRow, ListSoftware, SoftwareName } from './types'
import { errorText } from '@/lib/errorText'

/** Where the scan feature (#850) plugs "Scan selected" and "Run safe checks" into the Devices list's toolbar: a component registered as
 *  `slots['devices.actions']` gets `{ selectedIds: string[]; selected: DeviceRow[]; clearSelection: () => void }` (selected: the rows
 *  themselves, so a button can leave out the devices it may not touch and say why, #877 r1 M2). While nothing is registered the list has
 *  no selection column. The device page has `device.actions` (`{ assetId }`) for "Check this device now". */
export const DEVICES_ACTIONS_SLOT = 'devices.actions'
/** Where the scan feature puts "Scan network now" in the Devices page header, beside Export CSV and Add a device: `slots['devices.header']`
 *  gets no props. Scanning the whole network acts on the page, so it is not among the selection's actions. */
export const DEVICES_HEADER_SLOT = 'devices.header'

/** Type cell: icon, type, and the category when it says more than the type ("Switch Network", not "Server Servers");
 *  a guess says "likely" and its evidence on hover. */
function TypeCell({ d, dense }: { d: DeviceRow; dense?: boolean }) {
  const { t } = useTranslation('inventory')
  const { kind, guessed, applied } = shownKind(d)
  const appliedKind = applied ? d.applied?.kind : undefined
  const type = kindLabel(kind)
  const cat = kind === 'unknown' ? '' : categoryLabel(categoryOf(kind))
  const saysMore = cat && !cat.toLowerCase().startsWith(type.toLowerCase().slice(0, 4))
  return (
    // a long type with its marker ("Server management card", "not confirmed") wraps in its column instead of widening the table past a laptop
    <span className={cn('inline-flex flex-wrap items-center gap-x-1.5', dense && 'w-max max-w-32 min-[1360px]:max-w-48 2xl:max-w-none')} title={applied ? cat || undefined : cat && guessed && d.guess?.evidence ? `${cat}: ${d.guess.evidence}` : (guessed ? d.guess?.evidence : cat) || undefined}>
      <span className="inline-flex items-center gap-x-1.5">{createElement(kindIcon(kind), { className: 'size-4 shrink-0 text-muted', 'aria-hidden': true })}<span>{type}</span></span>
      {appliedKind ? <NotConfirmed v={appliedKind} /> : guessed ? <Chip tone="off">{t('guess.likely')}</Chip> : null}
      {saysMore && !dense ? <span className="text-caption text-muted">{cat}</span> : null}
    </span>
  )
}

/** Maker and model of what the row shows (INV-67), joined as the name joins them (makerModel: "HP LaserJet Pro" under maker "HP", never
 *  "HP HP LaserJet Pro"). A maker that is only the network card's is never put before a model: with a model the line shows the model
 *  alone ("Brother DCP-T720DW", not "Chongqing Fugui Electronics Brother DCP-T720DW"), without one the card maker. */
function hardwareLine(d: DeviceRow) {
  const model = d.applied?.model?.value ?? d.model?.value ?? ''
  const applied = d.applied?.vendor?.value // what an applying source gave shows where no source states it (INV-67)
  if (model && !applied && cardVendor(d.vendor)) return model
  return makerModel(applied ?? d.vendor?.value ?? '', model)
}

/** Under the name: maker and model on one line cut with an ellipsis, then the OS. A maker that is only the network
 *  card's is never put before the OS either ("Ubuntu 22.04", not "VMware Ubuntu 22.04"). The OS or firmware version decides the CVE
 *  match, so it is never the part cut: it wraps in full ("Windows Server 2025 Standard Evaluation 10.0.26100.1742"). The whole text is
 *  also the title. */
function HardwareLine({ d }: { d: DeviceRow }) {
  // a name that already says the maker and model ("Juniper Networks EX4200-48T") is not repeated under it; the OS still is
  const name = nameOf(d, kindLabel(d.kind)).toLowerCase()
  const nameApplied = namedByApplied(d) // the name row says "not confirmed" for it
  const full = hardwareLine(d)
  const model = d.applied?.model?.value ?? d.model?.value ?? ''
  const os = d.os?.value ?? ''
  const cardOnly = !model && !d.applied?.vendor && cardVendor(d.vendor) // the line is the card's maker alone
  const hw = !full || name.includes(full.toLowerCase()) || (model.length > 3 && name.includes(model.toLowerCase())) || (cardOnly && os) ? '' : full
  if (!hw && !os) return null
  // a maker or model a source applied on this line, unless the name's marker says it already
  const lineApplied = !nameApplied && hw ? (d.applied?.vendor ?? d.applied?.model) : undefined
  return (
    <span className="flex flex-wrap items-baseline gap-x-1.5 text-meta text-muted" title={[hw, os].filter(Boolean).join(', ') || undefined}>
      {hw ? <span className="min-w-0 max-w-full truncate">{hw}</span> : null}
      {lineApplied ? <NotConfirmed v={lineApplied} /> : null}
      {os ? <span className="min-w-0 max-w-full break-words">{os}</span> : null}
    </span>
  )
}

/** Sources cell (#849): which feeds report on the device, in the device page's words and in the order they win (SOURCE_WORDS), and "low
 *  confidence" when the weakest value is a guess. The whole list, never "+2": a desktop row has the room (it is the column that
 *  takes the width left), and a cut list hides the one source the reader looks for. The device page has every value with its source. */
function SourcesCell({ d }: { d: DeviceRow }) {
  const { t } = useTranslation('inventory')
  const feeds = feedsOfRow(d)
  const said = firstApplied(d.applied) // what the device says of itself, in the words the device page uses ("mDNS announcement")
  const list = SOURCES.filter((f) => feeds.has(f)).map((f) => (f === 'recog' && said ? appliedSourceWords(t, said) : t(SOURCE_WORDS[f])))
  if (!list.length) return <span className="text-faint">–</span>
  // a value an applying source gave shows where the weak one was: the row says "not confirmed", never a confidence for it
  const low = !d.applied && (d.summary?.confidence ?? 1) < 0.5
  // whole words, wrapping between sources (never inside one) when the column is narrow: a source is never cut
  return (
    <span className="block text-meta text-muted">
      {list.map((x, i) => <span key={x} className="whitespace-nowrap">{x}{i < list.length - 1 ? ', ' : ''}{i < list.length - 1 ? <wbr /> : null}</span>)}
      {/* the space sits outside the note, so the note can start a new line; the note itself wraps too */}
      {low ? <>{' '}<span className="text-warn">{t('search.lowConfidence')}</span></> : null}
    </span>
  )
}

/** Within this long, a device counts as seen now: its row says nothing (the page's summary counts them), so a list of devices that
 *  are all on the network does not repeat "now" on every row. */
const RECENT_MS = 3_600_000
const recentlySeen = (d: DeviceRow, now: number) => !neverSeen(d) && now - new Date(d.last_seen).getTime() < RECENT_MS

const olderThanTwoWeeks = (iso: string, now: number) => now - new Date(iso).getTime() > 14 * 86_400_000

/** "5 min. ago": the short relative time of a dense row; the exact time is in the title. */
function shortAgo(iso: string, now: number, locale: string) {
  const diff = (new Date(iso).getTime() - now) / 1000
  const abs = Math.abs(diff)
  const rtf = new Intl.RelativeTimeFormat(locale, { numeric: 'auto', style: 'narrow' })
  if (abs < 60) return rtf.format(0, 'second')
  if (abs < 3600) return rtf.format(Math.round(diff / 60), 'minute')
  if (abs < 86400) return rtf.format(Math.round(diff / 3600), 'hour')
  return rtf.format(Math.round(diff / 86400), 'day')
}

/** A row's Last seen: the last report of a sensor, scan or agent. A hand-added device none has reported reads Never, with when a
 *  person added it (in the title of a dense row, `now` given; in the words on a phone row). */
function LastSeen({ d, now }: { d: DeviceRow; now?: number }) {
  const { t, i18n } = useTranslation('inventory')
  if (neverSeen(d)) {
    return now === undefined
      ? <span>{t('col.neverSeenAdded', { when: fmtRelative(d.first_seen) })}</span>
      : <span className="whitespace-nowrap text-meta text-muted" title={t('col.neverSeenTitle', { when: fmtDateTime(d.first_seen) })}>{t('col.neverSeen')}</span>
  }
  if (now !== undefined && recentlySeen(d, now)) return <span className="sr-only">{t('col.recent')}</span>
  return now === undefined
    ? <time dateTime={d.last_seen}>{fmtRelative(d.last_seen)}</time>
    : <time className="whitespace-nowrap text-meta text-muted tabular-nums" dateTime={d.last_seen} title={fmtDateTime(d.last_seen)}>{olderThanTwoWeeks(d.last_seen, now) ? fmtDate(d.last_seen) : shortAgo(d.last_seen, now, i18n.language || 'en')}</time>
}

/** `dense` (a desktop row, one line): no ⓘ; the explanation is read out with the chip (sr-only) and shown to the mouse in a Tooltip that
 *  does not repeat it (#849 review L1). Elsewhere (phone rows) the chip keeps its ⓘ; the device page too. */
function NameChips({ d, dense }: { d: DeviceRow; dense?: boolean }) {
  const { t } = useTranslation('inventory')
  const tip = (chip: React.ReactNode, topic: string, text: string) => (dense
    ? <span className="inline-flex"><Tooltip content={text} side="top" describe={false}><span>{chip}</span></Tooltip><span className="sr-only">{text}</span></span>
    : <span className="inline-flex items-center gap-1">{chip}<InfoTip topic={topic}>{text}</InfoTip></span>)
  return (
    <>
      {d.is_box ? tip(<Chip tone="accent">{t('box.badge')}</Chip>, t('box.badge'), t('box.noDelete')) : null}
      {d.suspicious ? <Chip tone="warn">{t('chip.suspicious')}</Chip> : null}
      {d.fragile ? tip(<Chip tone="off">{t('chip.fragile')}</Chip>, t('chip.fragile'), t('chip.fragileHint')) : null}
      {d.private_mac ? tip(<Chip tone="off">{t('chip.privateMac')}</Chip>, t('chip.privateMac'), t('chip.privateMacHint')) : null}
    </>
  )
}

/** The query of both lists, kept in ?q= so a link, a reload and Back keep it. The box reads a local copy: a router update is a
 *  transition, and a controlled input fed straight from the URL drops keystrokes typed before it lands. A ?q= this page did not
 *  write itself (Back, a link, the old-URL redirect) replaces the copy. */
function useDeviceQuery() {
  const [params, setParams] = useSearchParams()
  const inUrl = params.get('q') ?? ''
  const [q, setLocal] = useState(inUrl)
  const written = useRef<string[]>([])
  useEffect(() => {
    const i = written.current.indexOf(inUrl)
    if (i >= 0) { written.current.splice(0, i + 1); return }
    written.current = []
    setLocal(inUrl)
  }, [inUrl])
  const setQ = (v: string) => {
    setLocal(v)
    const next = v.trim() ? v : ''
    written.current.push(next)
    setParams((p) => { const n = new URLSearchParams(p); if (next) n.set('q', next); else n.delete('q'); return n }, { replace: true })
  }
  return { q, setQ, clear: () => setQ('') }
}
type Query = ReturnType<typeof useDeviceQuery>

/** The search box of both lists. */
/** What Body puts in the toolbar of both lists: the count line and the page's buttons. */
type Bar = { all: number; pending: number; recent: number; actions: React.ReactNode }

/** `count` false: the list under it draws its own count line (To review: "2 new devices not added yet"). */
function DeviceSearch({ rows, top, now, query, same, bar, shown, count: withCount = true }: { rows: DeviceRow[]; top: SoftwareName[]; now: number; query: Query; same: SameIds; bar: Bar; shown: number; count?: boolean }) {
  const { t } = useTranslation(['inventory', 'scanning'])
  const keys = useMemo(() => deviceKeys(rows, now, same, top), [rows, now, same, top])
  const count = (key: string, value: string) => keys.find((x) => x.key === key)?.values?.find((v) => v.value === value)?.count
  const chips: TokenChip[] = [
    // The devices that carry risk first, as Defender's exposure filter does
    { token: 'risk:exploited', label: t('search.chip.exploited'), count: count('risk', 'exploited') },
    { token: 'risk:update_recommended', label: t('search.chip.update'), count: count('risk', 'update_recommended') },
    // the devices Vedette cannot check yet (version unknown, or nothing known): the way to the coverage gap (Home's "Fix" leads here)
    { token: 'check:cannot_check', label: t('search.chip.cannotCheck'), count: count('check', 'cannot_check') },
    { token: 'fragile', label: t('search.chip.fragile'), count: rows.filter((d) => d.fragile).length },
    { token: 'source:snmp', label: t('search.chip.snmp'), count: count('source', 'snmp') },
    { token: 'source:osquery', label: t('search.chip.osquery'), count: count('source', 'osquery') },
    { token: 'source:manual', label: t('search.chip.manual'), count: count('source', 'manual') },
    { token: 'has:findings', label: t('search.chip.findings'), count: count('has', 'findings') },
    { token: 'possible:same', label: t('search.chip.same'), count: count('possible', 'same') }, // rows to merge or keep separate
    // the automatic scans: the devices included one by one, and those the box does not scan by itself (filtered on the server)
    { token: 'scan:included', label: t('scanning:devicesFilter.chipIncluded'), count: count('scan', 'included') },
    { token: 'scan:off', label: t('scanning:devicesFilter.chipOff'), count: count('scan', 'off') },
  ]
  // A chip that would show 0 is left out (To review would read "SNMP 0, osquery 0, Manual 0"), unless it is on (#849 review L11).
  const shownChips = chips.filter((c) => c.count !== 0 || hasToken(query.q, c.token))
  return <TokenSearch value={query.q} onChange={query.setQ} keys={keys} chips={shownChips} label={t('search.label')} placeholder={t('search.placeholder')} chipsLabel={t('search.chipsLabel')} summary={withCount ? <CountLine q={query.q} shown={shown} total={rows.length} bar={bar} /> : null} actions={bar.actions} />
}

/** The toolbar's one count line, read out as the list changes (WCAG 4.1.3; the live region is always there so the first change and
 *  "0 of 32" are announced). Without a search: "29 devices, 6 not added" (the rows of this list, then the Not added tab's badge). With one: "1 of 32 devices
 *  shown" (this list; the other list's devices are not in it) and the not-yet-approved count. */
function CountLine({ q, shown, total, bar }: { q: string; shown: number; total: number; bar: Bar }) {
  const { t } = useTranslation('inventory')
  const text = q.trim()
    ? [t('search.shownOf', { shown, count: total }), bar.pending > 0 ? t('search.pending', { count: bar.pending }) : ''].filter(Boolean).join(' · ')
    : [bar.pending > 0 ? t('list.title', { count: bar.all, pending: bar.pending }) : t('list.titleAllApproved', { count: bar.all }),
        bar.recent > 0 ? t('list.recent', { count: bar.recent }) : ''].filter(Boolean).join(' · ')
  return <ListSummary id="devices">{text}</ListSummary>
}

/** How long the search's `software:` words must stay the same before the server is asked: each answer reads every device's lines. */
const SOFTWARE_SETTLE_MS = 300

/** `v` once it has stayed the same for `ms` (the first value at once, so a link with software: in it asks at once). */
function useSettled(v: string, ms: number): string {
  const [settled, setSettled] = useState(v)
  useEffect(() => {
    const id = setTimeout(() => setSettled(v), ms)
    return () => clearTimeout(id)
  }, [v, ms])
  return settled
}

/** The server's answer for the search's `software:` words (the list carries no software lines): `matches` is undefined while there
 *  are none or before the first answer; `waiting` while the answer for the words typed now is not in yet (an empty list then means
 *  "not known yet", not "no device runs it"); `error` when that answer failed. */
function useMatches(swWanted: string[]): { matches: SoftwareMatches | undefined; waiting: boolean; error: unknown } {
  const key = swWanted.join(',')
  const settled = useSettled(key, SOFTWARE_SETTLE_MS)
  const r = useSoftwareMatches(useMemo(() => (settled ? settled.split(',') : []), [settled]))
  const on = swWanted.length > 0
  const matches = useMemo(() => (on && r.data ? softwareMatches(r.data.items) : undefined), [on, r.data])
  const error = on && settled === key && r.isError ? r.error : null
  return { matches, waiting: on && !error && (settled !== key || r.isPlaceholderData || !r.data), error }
}

/** The server's answer for the search's `scan:` values (GET /inventory/devices?scan=, filtered before the list is capped): the ids per
 *  value; a value whose answer is not in yet reads the rows' own scan_scope. */
function useScanIds(q: string): ScanIds | undefined {
  const wanted = scanValues(q)
  const included = useDevicesWhere(wanted.includes('included') ? 'scan=included' : '')
  const off = useDevicesWhere(wanted.includes('off') ? 'scan=off' : '')
  return useMemo(() => {
    if (!wanted.length) return undefined
    const m = new Map<string, ReadonlySet<string>>()
    if (included.data) m.set('included', new Set(included.data.items.map((d) => d.id)))
    if (off.data) m.set('off', new Set(off.data.items.map((d) => d.id)))
    return m
  }, [wanted.join(), included.data, off.data]) // eslint-disable-line react-hooks/exhaustive-deps -- keyed by the values
}

/** What an empty list says while the `software:` answer is not in, or when it failed; undefined: the usual "no match". */
function SoftwareNote({ waiting, error }: { waiting: boolean; error: unknown }) {
  const { t } = useTranslation('inventory')
  if (error) return <span role="alert">{errorText(error)}</span>
  return waiting ? <span>{t('search.softwareWaiting')}</span> : null
}

/** Devices: the approved list (#849). */
function DevicesList({ rows, top, now, query, same, bar }: { rows: DeviceRow[]; top: SoftwareName[]; now: number; query: Query; same: SamePairsBy; bar: Bar }) {
  const { t } = useTranslation('inventory')
  const navigate = useNavigate()
  const { q, clear } = query
  const deferred = useDeferredValue(q)
  const swWanted = useMemo(() => softwareValues(deferred), [deferred])
  const sw = useMatches(swWanted)
  const { matches } = sw
  const scanIds = useScanIds(deferred)
  const shown = useMemo(() => filterDevices(rows, deferred, now, same.ids, matches, scanIds), [rows, deferred, now, same.ids, matches, scanIds])
  const admin = useCan('admin')
  // the selection serves the scan buttons (slot) and, for an admin, Merge
  const selecting = slotComponents(DEVICES_ACTIONS_SLOT).length > 0 || admin
  const [sel, ops] = useRowSelection()
  const [merging, setMerging] = useState<MergeStart | null>(null)
  const shownIds = shown.map((d) => d.id)
  const rowMenu = (d: DeviceRow) => (admin && !d.is_box ? <RowMenu d={d} suggested={same.suggested.get(d.id) ?? []} onMerge={setMerging} /> : null)
  const dash = <span className="text-muted">–</span>
  const nameLink = (d: DeviceRow, cls = '') => <RowTitle to={`/devices/${d.id}`} className={cls}>{nameOf(d, kindLabel(d.kind))}</RowTitle>
  const stale = rows.some((d) => !recentlySeen(d, now))
  const columns: ColumnDef<DeviceRow>[] = [
    ...(selecting ? [{
      id: 'select', enableSorting: false,
      header: () => <Checkbox aria-label={t('select.all')} checked={groupState(shownIds, sel)} onCheckedChange={(v) => (v === true ? ops.add(shownIds) : ops.remove(shownIds))} />,
      cell: ({ row }) => <span onClick={(e) => e.stopPropagation()}><Checkbox aria-label={t('select.one', { name: nameOf(row.original, kindLabel(row.original.kind)) })} checked={sel.has(row.original.id)} onCheckedChange={(v) => ops.toggle(row.original.id, v === true)} /></span>,
    } satisfies ColumnDef<DeviceRow>] : []),
    // One cell for the name and what the device is: the name (cut with an ellipsis, in full on hover), and under it maker, model and OS.
    // It has a fixed width, so the risk marker sits right after the name; the Sources column takes the width left. The width steps
    // with the window so a 1280 px laptop (sidebar open) fits the whole table without sideways scroll.
    { id: 'name', header: t('col.name'), accessorFn: (d) => nameOf(d, kindLabel(d.kind)), cell: ({ row }) => {
      const d = row.original
      const name = nameOf(d, kindLabel(d.kind))
      const nameApplied = namedByApplied(d) // the name rests on a maker or model a source applied: "not confirmed" right after it
      return (
        <div className="w-52 min-w-0 lg:w-56 min-[1360px]:w-64 2xl:w-72">
          {/* the name gets the cell's width first: its marker and chips wrap under it rather than cut it to a few letters */}
          <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
            <RowTitle to={`/devices/${d.id}`} title={name} className="min-w-0 max-w-full truncate">{name}</RowTitle>
            {nameApplied ? <NotConfirmed v={nameApplied} /> : null}
            <NameChips d={d} dense /><SameChip id={d.id} others={same.others.get(d.id) ?? []} />
          </div>
          <HardwareLine d={d} />
        </div>
      )
    } },
    // The risk marker, sortable (worst first on the first click); empty for a clean device
    { id: 'risk', header: t('risk.column'), sortDescFirst: true, accessorFn: (d) => riskRank(d.risk), cell: ({ row }) => row.original.risk || row.original.check?.state === 'checked' || row.original.check?.muted ? <RiskMarker id={row.original.id} risk={row.original.risk} check={row.original.check} /> : <span className="text-faint" aria-label={t('risk.none')}>–</span> },
    { id: 'ip', header: t('col.ip'), accessorFn: (d) => d.ip, cell: ({ row }) => <span className="whitespace-nowrap tabular-nums">{row.original.ip}</span> },
    { id: 'kind', header: t('col.kind'), accessorFn: (d) => { const k = shownKind(d).kind; return `${kindLabel(k)} ${categoryLabel(categoryOf(k))}` }, cell: ({ row }) => <TypeCell d={row.original} dense /> },
    // M2: with software: in the search the list answers "which devices run it, at which version" (the old Software tab), as runZero does.
    ...(swWanted.length ? [{
      id: 'matched', header: t('col.matched'), accessorFn: (d: DeviceRow) => matchSoftware(d, swWanted, matches).map((x) => x.display).join(' '),
      cell: ({ row }: { row: { original: DeviceRow } }) => {
        const m = matchSoftware(row.original, swWanted, matches)
        if (!m.length) return dash
        const line = (x: ListSoftware) => `${x.display} ${x.version ?? t('software.noVersion')}`
        return (
          <span className="flex items-center gap-1.5 whitespace-nowrap" title={m.map((x) => `${line(x)} (${t(`common:source.${x.source}`)})`).join('\n')}>
            <span className="font-medium">{m[0]!.display}</span><span className="tabular-nums">{m[0]!.version ?? <span className="text-muted">{t('software.noVersion')}</span>}</span>
            {m.length > 1 ? <span className="text-meta text-muted tabular-nums">{`+${m.length - 1}`}</span> : null}
          </span>
        )
      },
    } satisfies ColumnDef<DeviceRow>] : []),
    { id: 'source', header: t('col.sources'), accessorFn: (d) => SOURCES.filter((f) => feedsOfRow(d).has(f)).join(' '), cell: ({ row }) => <SourcesCell d={row.original} /> },
    // a hand-added device no report has seen sorts as the oldest and reads Never, its added time in the tooltip; a device seen in the
    // last hour says nothing, and while every device is, the column is not there (the page's summary counts them)
    ...(stale ? [{ id: 'seen', header: t('col.lastSeen'), accessorFn: (d: DeviceRow) => (neverSeen(d) ? 0 : new Date(d.last_seen).getTime()), cell: ({ row }: { row: { original: DeviceRow } }) => <LastSeen d={row.original} now={now} /> } satisfies ColumnDef<DeviceRow>] : []),
    ...(admin ? [{ id: 'actions', enableSorting: false, header: () => <span className="sr-only">{t('software.actions')}</span>, cell: ({ row }: { row: { original: DeviceRow } }) => rowMenu(row.original) } satisfies ColumnDef<DeviceRow>] : []),
  ]
  return (
    <section aria-label={t('tabs.devices')} className="grid min-w-0 gap-3">
      <DeviceSearch rows={rows} top={top} now={now} query={query} same={same.ids} shown={shown.length}
        bar={{ ...bar, actions: selecting ? (
          // the selection's actions, one group beside the search and Filters: always there, so ticking rows never moves the toolbar;
          // on a phone the group wraps under the search as a whole
          <div role="group" aria-label={t('select.actions')} className="flex flex-wrap items-center gap-2 sm:flex-nowrap" data-testid="selection-actions">
            {admin ? <MergeSelected rows={rows} sel={sel} onMerge={setMerging} /> : null}
            <Slot name={DEVICES_ACTIONS_SLOT} props={{ selectedIds: [...sel], selected: rows.filter((d) => sel.has(d.id)), clearSelection: ops.clear }} />
          </div>
        ) : bar.actions }} />
      <DataTable caption={t('table.caption')} data={shown} columns={columns} initialSort={[{ id: 'risk', desc: true }]} fillColumn="source"
        search={false} urlKey="devices" resetPageOn={deferred}
        onRowClick={(d) => void navigate(`/devices/${d.id}`)}
        empty={t('table.emptyApproved')} filtered={!!q} onClearFilters={clear}
        emptyFiltered={sw.waiting || sw.error ? <SoftwareNote {...sw} /> : undefined}
        mobileRow={(d) => {
          const hw = hardwareLine(d)
          return (
            <div className="flex items-start gap-2">
            {selecting ? <span className="pt-0.5"><Checkbox aria-label={t('select.one', { name: nameOf(d, kindLabel(d.kind)) })} checked={sel.has(d.id)} onCheckedChange={(v) => ops.toggle(d.id, v === true)} /></span> : null}
            <div className="grid min-w-0 flex-1 gap-1.5">
              <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                {nameLink(d, 'min-w-0 [overflow-wrap:anywhere]')}
                {(() => { const v = namedByApplied(d); return v ? <NotConfirmed v={v} /> : null })()}
                <RiskMarker id={d.id} risk={d.risk} check={d.check} />
                <NameChips d={d} dense />
              </div>
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-meta text-muted">
                <TypeCell d={d} dense />
                {d.ip && d.ip !== '—' ? <span className="tabular-nums">{d.ip}</span> : null}
                {hw ? <span className="min-w-0 [overflow-wrap:anywhere]">{hw}</span> : null}
              </div>
              {swWanted.length ? (() => {
                // the phone's Matched software line (#849): what software: found on this device, with its version
                const m = matchSoftware(d, swWanted, matches)
                return m.length ? <p className="text-meta">{m.map((x) => `${x.display} ${x.version ?? t('software.noVersion')}`).join(', ')}</p> : null
              })() : null}
              {recentlySeen(d, now) ? null : <p className="text-caption text-muted"><LastSeen d={d} /></p>}
            </div>
            {rowMenu(d)}
            </div>
          )
        }} />
      {/* the list keeps its page, search and sort underneath; the devices that went leave the selection */}
      {merging ? <MergeFlow start={merging} onClose={() => setMerging(null)} onMerged={(kept, gone) => ops.remove([kept, ...gone])} /> : null}
    </section>
  )
}

/** "Merge (n)" over the selection (admin): n leaves out the box (it is always its own device). It stays in the toolbar whatever is
 *  ticked, at one place and width: fewer than two devices, or more than one merge takes, make it inactive and it says why from the
 *  button (a line under it would move the toolbar each time the selection changes); a ticked box is said as its description. */
function MergeSelected({ rows, sel, onMerge }: { rows: DeviceRow[]; sel: ReadonlySet<string>; onMerge: (s: MergeStart) => void }) {
  const { t } = useTranslation('inventory')
  const picked = rows.filter((d) => sel.has(d.id))
  const ids = picked.filter((d) => !d.is_box).map((d) => d.id)
  const box = picked.some((d) => d.is_box)
  const boxNote = box ? t('merge.bulkBoxLeftOut') : null
  const tooMany = ids.length > MERGE_MAX_FROM + 1
  const why = ids.length < 2 ? [t('merge.bulkOne'), boxNote].filter(Boolean).join(' ') : tooMany ? t('merge.bulkTooMany', { max: MERGE_MAX_FROM + 1, from: MERGE_MAX_FROM }) : null
  const label = t('merge.bulk', { count: ids.length })
  const content = <><GitMerge />{label}</>
  if (why) return <InactiveButton size="sm" name={label} aria-label={t('merge.bulkLabel', { count: ids.length })} reason={why}>{content}</InactiveButton>
  return (
    <>
      <Button size="sm" variant="primary" aria-label={t('merge.bulkLabel', { count: ids.length })} title={boxNote ?? undefined} aria-describedby={boxNote ? 'merge-bulk-box' : undefined} onClick={() => onMerge({ ids })}>{content}</Button>
      {boxNote ? <span id="merge-bulk-box" hidden>{boxNote}</span> : null}
    </>
  )
}

/** A row's menu (admin): "Merge with…" (pick the twins), and "Merge with X" for each device the box suggests as the same one. */
function RowMenu({ d, suggested, onMerge }: { d: DeviceRow; suggested: (Suggestion & { name: string })[]; onMerge: (s: MergeStart) => void }) {
  const { t } = useTranslation('inventory')
  const name = nameOf(d, kindLabel(d.kind))
  return (
    <span onClick={(e) => e.stopPropagation()} className="inline-flex">
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button size="icon" variant="ghost" aria-label={t('merge.rowMenu', { name })} title={t('merge.rowMenu', { name })}><MoreHorizontal /></Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end">
          {suggested.map((s) => (
            <DropdownMenuItem key={s.id} onSelect={() => onMerge({ ids: [d.id, s.id] })}><GitMerge />{t('merge.withSuggested', { name: s.name })}</DropdownMenuItem>
          ))}
          <DropdownMenuItem onSelect={() => onMerge({ pickFor: { id: d.id, label: name, name: d.name, hostname: d.hostname, vendor: d.vendor, model: d.model, macs: d.mac ? [d.mac] : [] }, suggested })}>
            <GitMerge />{t('merge.withMenu')}
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
    </span>
  )
}

/** To review: found by a scan or by listening, not added yet (S-INV-3), with the quiet ones in its collapsed Seen briefly group. Same search box. */
function ReviewList({ rows, seen, top, now, notifyNew, notifyAvailable, query, same, bar }: { rows: DeviceRow[]; seen: DeviceRow[]; top: SoftwareName[]; now: number; notifyNew: boolean; notifyAvailable: boolean; query: Query; same: SamePairsBy; bar: Bar }) {
  const { q, clear } = query
  const deferred = useDeferredValue(q)
  const swWanted = useMemo(() => softwareValues(deferred), [deferred])
  const sw = useMatches(swWanted)
  const { matches } = sw
  const scanIds = useScanIds(deferred)
  const shown = useMemo(() => filterDevices(rows, deferred, now, same.ids, matches, scanIds), [rows, deferred, now, same.ids, matches, scanIds])
  const seenShown = useMemo(() => filterDevices(seen, deferred, now, same.ids, matches, scanIds), [seen, deferred, now, same.ids, matches, scanIds])
  return (
    <section className="grid min-w-0 gap-3">
      <PendingPanel items={shown} seen={seenShown} seenTotal={seen.length} total={rows.length} notifyNew={notifyNew} notifyAvailable={notifyAvailable} sameAs={same.others}
        search={<DeviceSearch rows={rows} top={top} now={now} query={query} same={same.ids} bar={bar} shown={shown.length} count={false} />} filtered={!!q} onClear={clear}
        none={sw.waiting || sw.error ? <SoftwareNote {...sw} /> : undefined} />
    </section>
  )
}

/** #829: the pairs of GET /inventory/possible-same by device: the names of the others, and every id in a pair. One cached read. */
type SamePairsBy = { ids: SameIds; others: ReadonlyMap<string, string[]>; suggested: ReadonlyMap<string, (Suggestion & { name: string })[]> }
function usePairsByDevice(): SamePairsBy {
  const q = usePossibleSame()
  return useMemo(() => {
    const others = new Map<string, string[]>()
    const suggested = new Map<string, (Suggestion & { name: string })[]>()
    for (const p of q.data?.items ?? []) {
      others.set(p.a.id, [...(others.get(p.a.id) ?? []), p.b.name])
      others.set(p.b.id, [...(others.get(p.b.id) ?? []), p.a.name])
      suggested.set(p.a.id, [...(suggested.get(p.a.id) ?? []), { id: p.b.id, name: p.b.name, reason: p.reason, why: p.why }])
      suggested.set(p.b.id, [...(suggested.get(p.b.id) ?? []), { id: p.a.id, name: p.a.name, reason: p.reason, why: p.why }])
    }
    return { ids: new Set(others.keys()), others, suggested }
  }, [q.data])
}

/** The empty state. When a range is saved it says Vedette is watching it instead of asking for one again (S-INV-1); the settings are read only here, and only by an admin. */
function NoDevices({ boxOnly, canOp, canAdmin, needRole, onAdd }: { boxOnly: boolean; canOp: boolean; canAdmin: boolean; needRole: string | undefined; onAdd: (m: Method) => void }) {
  const { t } = useTranslation('inventory')
  const st = useSettings(canAdmin)
  const ranges = canAdmin && st.data ? (st.data.lan_ranges.length > 0 ? 'saved' : 'none') : 'unknown'
  const kind = ranges === 'saved' ? 'Watching' : ranges === 'none' ? '' : 'Neutral'
  const body = (boxOnly ? 'empty.bodyBoxOnly' : 'empty.body') + kind
  return (
    <EmptyState art={boxOnly ? undefined : 'no-devices'} title={boxOnly ? t('empty.titleBoxOnly') : t('empty.title')} info={t('empty.info')} action={<div className="flex flex-wrap gap-2"><Button variant="primary" disabled={!canOp} title={needRole} onClick={() => onAdd('manual')}>{t('add.open')}</Button><Button disabled={!canOp} title={needRole} onClick={() => onAdd('csv')}>{t('import.open')}</Button>{ranges === 'none' ? <Link to="/scans?tab=policy#range-input" className={cn(buttonVariants({ variant: 'secondary' }))}>{t('empty.range')}</Link> : null}</div>}>{t(body)}</EmptyState>
  )
}

function Body() {
  const { t } = useTranslation('inventory')
  const [params, setParams] = useSearchParams()
  const q = useDevices()
  const query = useDeviceQuery()
  const same = usePairsByDevice()
  const canOp = useCan('operator')
  const canAdmin = useCan('admin')
  const needRole = canOp ? undefined : t('common:needRole', { role: t('common:role.operator') })
  const rawAdd = params.get('add')
  const addMethod = METHODS.find((m) => m === rawAdd) ?? (rawAdd ? 'manual' : null)
  const setAdd = (m: Method | null) => { const p = new URLSearchParams(params); if (m) p.set('add', m); else p.delete('add'); setParams(p, { replace: true }) }
  const old = fromOldUrl(params)
  const lists = useMemo(() => {
    const items = q.data?.items ?? []
    const real = items.filter((d) => !declaredSoftwareOnly(d))
    // One rule, the server's `state`: Devices holds the added devices only; To review the others, with the quiet ones in its collapsed
    // Seen briefly group (they count as To review only once they earn a look)
    return { approved: real.filter((d) => d.state === 'added'), pending: real.filter((d) => d.state === 'review'), seen: real.filter((d) => d.state === 'seen'), declared: items.length - real.length }
  }, [q.data])
  if (old) return <Navigate replace to={{ search: `?${old}` }} />
  const all = lists.approved.length + lists.pending.length + lists.seen.length
  // Declared software is not a device (#849): one line says where it is, also when it is all there is (#849 review L13).
  const declaredLine = lists.declared > 0 ? (
    <p className="mt-4 text-meta text-muted">
      {t('declaredPage.elsewhere', { count: lists.declared })}{' '}
      <Link to="/settings/declared-software" className="link">{t('declaredPage.open')}</Link>
    </p>
  ) : null
  const pending = lists.pending.length
  // The title names the page; "12 devices, 2 not yet approved" is the small line of the toolbar over the list.
  // Export, Sensor and agents and Add act on the page: they sit in its header; the toolbar keeps what acts on the selection.
  const buttons = (
    <>
      {/* "Scan network now" (the scanning module's): it acts on the whole network, not on the selection */}
      <Slot name={DEVICES_HEADER_SLOT} props={{}} />
      {/* Nothing to export before the first device */}
      {all > 0 ? <DownloadButton variant="ghost" className="max-sm:[&>span]:after:content-none" path="/inventory/export.csv" filename="vedette-devices.csv" onError={(e) => toast.error(errorText(e))} aria-label={t('export')}><Download /><span className="max-sm:hidden">{t('export')}</span></DownloadButton> : null}
      {canAdmin ? <Link to="/devices/setup" title={t('setup.linkLabel')} aria-label={t('setup.title')} className={cn(buttonVariants({ variant: 'ghost' }))}><Settings2 /><span className="max-sm:hidden">{t('setup.title')}</span></Link> : null}
      <Button variant="primary" disabled={!canOp} title={needRole} onClick={() => setAdd('manual')}><Plus />{t('add.open')}</Button>
    </>
  )
  const now = q.dataUpdatedAt
  // the count line sits over the Devices tab: it counts the rows that tab lists (the added devices), and the not-added count is the
  // Not added tab's own badge (its Seen briefly group says its own number there), so "44 devices" never heads 29 rows
  const bar: Bar = { all: lists.approved.length, pending, recent: lists.approved.filter((d) => recentlySeen(d, now)).length, actions: null }

  return (
    <>
      <PageHeader title={t('common:shell.devices')} stories={['S-INV-1', 'S-INV-2', 'S-INV-3', 'S-INV-4']}
        info={<><p>{t('list.meta')}</p><p>{t('list.metaInfo')}</p></>}
        actions={buttons} />
      {/* what the box changed by itself in SNMP settings, for an admin, until dismissed */}
      <SnmpNotices />
      <QueryState query={q}>
        {(d) => {
          if (all === 0) return <><NoDevices boxOnly={false} canOp={canOp} canAdmin={canAdmin} needRole={needRole} onAdd={setAdd} />{declaredLine}</>
          return (
            <>
              {all === 1 && lists.approved[0]?.is_box ? (
                <div className="mb-6"><NoDevices boxOnly canOp={canOp} canAdmin={canAdmin} needRole={needRole} onAdd={setAdd} /></div>
              ) : null}
              {/* #949: findings could not answer; the list still shows, quietly without risk marks */}
              {d.risk_unavailable ? <p role="status" className="mb-3 text-meta text-muted">{t('risk.unavailable')}</p> : null}
              <PageTabs label={t('tabs.label')} tabs={[
                { id: 'devices', label: t('tabs.devices'), panel: <DevicesList rows={lists.approved} top={d.top_software.devices} now={now} query={query} same={same} bar={bar} /> },
                { id: 'review', label: t('tabs.review'), panel: <ReviewList rows={lists.pending} seen={lists.seen} top={d.top_software.review} now={now} notifyNew={d.notify_new} notifyAvailable={d.notify_available} query={query} same={same} bar={bar} />, badge: { count: pending, label: t('tabs.reviewBadge'), tone: 'off' } },
                // The devices a person ignored, only while there are any (an old ?tab=ignored link lands on Devices then)
                ...(d.counts.ignored > 0 ? [{ id: 'ignored', label: t('tabs.ignoredCount', { count: d.counts.ignored }), panel: <IgnoredPanel /> }] : []),
              ]} />
              {declaredLine}
            </>
          )
        }}
      </QueryState>
      {/* M1: ?add= opens the dialog only for someone who may add (a viewer's old ?tab=add link lands on the list). The URL follows the
          method picked, so a reload reopens it there (L12); the dialog is keyed on open/closed only, so that does not remount it. */}
      <AddDialog key={addMethod && canOp ? 'open' : 'closed'} open={!!addMethod && canOp} method={addMethod ?? 'manual'} onMethod={setAdd} onOpenChange={(o) => { if (!o) setAdd(null) }} />
    </>
  )
}

export default function DevicesPage() {
  const { t } = useTranslation('inventory')
  return (
    <RequireModule module="inventory" fallback={<><PageHeader title={t('off.title')} /><ModuleOff module="inventory">{t('off.body')}</ModuleOff></>}>
      <Body />
    </RequireModule>
  )
}
