// Gallery sections for the motion system, the combobox, the date field, the saving switch, the watch status and the list footer.
import { useEffect, useRef, useState } from 'react'
import { Plus, RotateCcw } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Collapse } from '@/components/ui/collapse'
import { Combobox, type ComboOption } from '@/components/ui/combobox'
import { DateField, today } from '@/components/ui/date-field'
import { Field, Label } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { DataTable, type ColumnDef } from '@/components/common/DataTable'
import { KpiGrid, KpiTile } from '@/components/common/KpiTile'
import { ExpandToggle } from '@/components/common/ListParts'
import { Loading } from '@/components/common/States'
import { PipelineStatus } from '@/app/PipelineStatus'
import { timeZoneOptions } from '@/features/core/util'
import { cn } from '@/lib/utils'
import { GSection, Labeled, Row, Specimen } from './specimens'

const DURATIONS = [
  ['--motion-fast', '120 ms', 'Hover, a switch thumb, exits, a fade under reduced motion'],
  ['--motion-base', '180 ms', 'Menus and popovers, fades, a part folding back, the mark of a tab or segment'],
  ['--motion-slow', '240 ms', 'Dialogs and the drawer, a part opening on its height'],
] as const

export function Motion() {
  const [open, setOpen] = useState(true)
  const [n, setN] = useState(1284)
  const [busy, setBusy] = useState(true)
  const [play, setPlay] = useState(false)
  return (
    <GSection id="motion" title="Motion" lead="Things move only in answer to a person, and only to show what changed: a sheet slides in, a dialog scales up, a menu lifts, a group opens on its height, a figure counts. With Reduce motion on, the large moves become a short fade, but what tells a state keeps moving: spinners, progress and the skeleton shimmer.">
      <Specimen title="Tokens" action={<Button size="sm" variant="ghost" onClick={() => setPlay((p) => !p)}>{play ? 'Reset' : 'Play'}</Button>} note="One curve, ease-out cubic-bezier(.2, .7, .2, 1), for entries and exits alike. In a class: duration-(--motion-base) ease-out; an animation: animate-pop, animate-dialog-in, animate-sheet-in and their -out pairs.">
        <dl className="grid gap-px overflow-hidden rounded-lg border border-rule bg-rule sm:grid-cols-3">
          {DURATIONS.map(([name, ms, use]) => (
            <div key={name} className="grid content-start gap-1 bg-surface px-4 py-3">
              <dt className="flex items-baseline justify-between gap-2"><code className="font-mono text-caption text-ink">{name}</code><span className="text-sm font-semibold tabular-nums">{ms}</span></dt>
              <dd className="text-meta text-muted">{use}</dd>
              <dd aria-hidden className="mt-2 h-1.5 overflow-hidden rounded-full bg-sunken"><i className={cn('block h-full rounded-full bg-accent-vivid transition-[width] ease-out', play ? 'w-full' : 'w-0')} style={{ transitionDuration: `var(${name})` }} /></dd>
            </div>
          ))}
        </dl>
      </Specimen>
      <div className="grid gap-6 md:grid-cols-2">
        <Specimen title="State keeps moving" note="These run under Reduce motion too: they say the box is working.">
          <Row className="gap-6">
            <Labeled label="Button busy"><Button variant="primary" busy={busy} busyLabel="Saving…" onClick={() => setBusy(true)}>Save</Button></Labeled>
            <Labeled label="Switch saving"><Switch checked pending working aria-label="Saving demo" /></Labeled>
            <Button size="sm" variant="ghost" onClick={() => setBusy((b) => !b)}>{busy ? 'Stop' : 'Busy again'}</Button>
          </Row>
          <div className="mt-5"><Loading rows={2} /></div>
        </Specimen>
        <Specimen title="Height and figures" note="A group opens and closes on its height (Collapse); a KPI or stat counts to a new value (CountUp). Both are instant under Reduce motion.">
          <div className="grid gap-4">
            <div className="overflow-hidden rounded-lg border border-rule bg-surface">
              <div className="flex items-center gap-1 px-2 py-1.5"><ExpandToggle open={open} onToggle={() => setOpen((o) => !o)} label="Show the CVEs of this fix" /><span className="text-sm font-medium">Update OpenSSH to 10.6</span></div>
              <Collapse open={open} className="border-t border-rule bg-subtle">
                {['CVE-2025-26465', 'CVE-2025-26466', 'CVE-2024-6387'].map((c) => <p key={c} className="flex h-9 items-center pl-11 font-mono text-meta text-muted">{c}</p>)}
              </Collapse>
            </div>
            <KpiGrid label="Count demo" className="mb-0 grid-cols-2">
              <KpiTile value={n} label="CVEs to update" />
              <li className="grid place-items-center bg-surface p-3"><Button size="sm" onClick={() => setN((v) => (v === 1284 ? 1191 : 1284))}><RotateCcw />{n === 1284 ? 'Fix 93' : 'Undo'}</Button></li>
            </KpiGrid>
          </div>
        </Specimen>
      </div>
    </GSection>
  )
}

const MODELS: ComboOption[] = ['gpt-5.2', 'gpt-5.2-mini', 'gemini-3-pro', 'gemini-3-flash', 'llama-4-70b-instruct', 'llama-4-8b-instruct', 'qwen3-32b', 'mistral-large-3', 'deepseek-v4', 'gemma-3-27b', 'granite-4-8b']
  .map((m) => ({ value: m }))

export function ComboSpecimen() {
  const [zone, setZone] = useState('Asia/Ho_Chi_Minh')
  const [model, setModel] = useState('gpt-5.2-mini')
  const [device, setDevice] = useState('')
  return (
    <Specimen title="Combobox" note="Any choice among more than about 10 options. A click shows the whole list with the chosen option in view; typing narrows it; ↓ ↑, Home, End, Enter and Esc work. allowCustom keeps a value that is not listed (a model the provider did not list).">
      <div className="grid gap-4 md:grid-cols-3">
        <Field label="Time zone" htmlFor="g-cb-tz" hint="Grouped by region, with the offset today."><Combobox id="g-cb-tz" value={zone} onChange={setZone} options={timeZoneOptions()} allowCustom listLabel="Time zones" /></Field>
        <Field label="Model" htmlFor="g-cb-model" hint="Listed by the provider, or type your own."><Combobox id="g-cb-model" value={model} onChange={setModel} options={MODELS} allowCustom listLabel="Models" /></Field>
        <Field label="Device" htmlFor="g-cb-dev" hint="Only listed values."><Combobox id="g-cb-dev" value={device} onChange={setDevice} placeholder="Choose a device" listLabel="Devices"
          options={['FW-HQ', 'NAS-PHOTOS', 'PC-ACCOUNTS-01', 'WEB01', 'Juniper Networks EX4200-48T', 'DESKTOP-55UKKFV', 'DESKTOP-7QK2MPL', 'BN340', 'PRINTER-2F', 'CAM-LOBBY', 'AP-FLOOR-3', 'VPN-GW'].map((d) => ({ value: d, hint: '192.168.10.' + (d.length * 7) }))} /></Field>
      </div>
    </Specimen>
  )
}

/** The day `n` days from today ('YYYY-MM-DD'). */
const fromToday = (n: number) => { const [y = 0, m = 1, d = 1] = today().split('-').map(Number); return new Date(Date.UTC(y, m - 1, d + n)).toISOString().slice(0, 10) }

export function DateSpecimen() {
  const [until, setUntil] = useState(() => fromToday(30))
  const [from, setFrom] = useState('')
  const [to, setTo] = useState('')
  return (
    <Specimen title="Date field" note="Every date the person picks. It shows the day as the app writes it (8 Dec 2026) and takes it typed: 8 Dec 2026, Dec 8, 2026-12-08, 8/12/2026, today. A full day counts as it is typed; anything else on Enter or when the field is left, and a day it cannot read goes back. The calendar: ← → ↑ ↓, Page Up/Down a month (Shift: a year), Home/End, Enter, Esc; Alt+↓ opens it from the field. min/max grey the days outside and move a typed day to the edge.">
      <div className="grid gap-4 md:grid-cols-3">
        <Field label="Accept the risk until" htmlFor="g-df-until" hint="From tomorrow up to one year (min and max)."><DateField id="g-df-until" value={until} onChange={setUntil} min={fromToday(1)} max={fromToday(365)} required /></Field>
        <Field label="From" htmlFor="g-df-from" hint="A filter: empty is any day; Clear empties it."><DateField id="g-df-from" value={from} onChange={setFrom} max={to || undefined} placeholder="Any day" /></Field>
        <Field label="To" htmlFor="g-df-to" error={from && to && to < from ? 'The end is before the start.' : undefined}><DateField id="g-df-to" value={to} onChange={setTo} min={from || undefined} placeholder="Any day" /></Field>
        <Field label="Disabled" htmlFor="g-df-off"><DateField id="g-df-off" value="2026-12-08" onChange={() => {}} disabled /></Field>
      </div>
    </Specimen>
  )
}

/** A save that takes a moment and fails one time in three, to show the switch's saving and failing states. */
function useFakeSave() {
  const [state, setState] = useState({ isPending: false, isError: false })
  const timer = useRef<number | undefined>(undefined)
  useEffect(() => () => window.clearTimeout(timer.current), [])
  const run = (fail: boolean, done: () => void) => {
    setState({ isPending: true, isError: false })
    timer.current = window.setTimeout(() => { setState({ isPending: false, isError: fail }); if (!fail) done() }, 1400)
  }
  return { ...state, run }
}

export function SwitchSpecimen() {
  const [a, setA] = useState(false)
  const [b] = useState(true)
  const okSave = useFakeSave()
  const badSave = useFakeSave()
  const [starting, setStarting] = useState(false)
  const [c, setC] = useState(false)
  return (
    <Specimen title="Switch that saves at once" note="pending={save.isPending} failed={save.isError}: the thumb moves at once with a spinner in it, settles when the new state comes back, and slides back if the save fails (the page shows why). working: the server reports a longer change, with its words beside it.">
      <Row className="gap-x-8">
        <label className="flex items-center gap-2 text-sm"><Switch checked={a} pending={okSave.isPending} failed={okSave.isError} onCheckedChange={(v) => okSave.run(false, () => setA(v))} />Saves</label>
        <label className="flex items-center gap-2 text-sm"><Switch checked={b} pending={badSave.isPending} failed={badSave.isError} onCheckedChange={() => badSave.run(true, () => {})} />Fails and goes back</label>
        <span className="flex items-center gap-2 text-sm">
          <Switch id="g-sw-start" checked={c} working={starting} pendingLabel="Starting…" aria-label="Network scan"
            onCheckedChange={(v) => { setC(v); if (v) { setStarting(true); window.setTimeout(() => setStarting(false), 2600) } }} />
          <Label htmlFor="g-sw-start" className="font-normal">Network scan</Label>
        </span>
        {badSave.isError ? <span role="alert" className="text-meta text-danger">The box refused the change.</span> : null}
      </Row>
    </Specimen>
  )
}

export function StatusSpecimen() {
  return (
    <Specimen title="Watch status" note="The top bar's chip: is the threat data fresh? It opens the three steps the box runs on its own. Live on this box.">
      <Row><PipelineStatus /><span className="text-meta text-faint">Click it.</span></Row>
    </Specimen>
  )
}

type Pkg = { name: string; version: string; source: string }
const PKGS: Pkg[] = Array.from({ length: 497 }, (_, i) => ({ name: ['openssl', 'openssh-server', 'nginx', 'curl', 'libxml2', 'sudo', 'bash', 'zlib'][i % 8]! + (i > 7 ? `-${i}` : ''), version: `${1 + (i % 4)}.${i % 10}.${i % 7}`, source: i % 3 ? 'Agent' : 'SNMP' }))
const PKG_COLS: ColumnDef<Pkg>[] = [
  { id: 'name', header: 'Name', accessorFn: (p) => p.name, cell: ({ row }) => <span className="font-medium text-ink">{row.original.name}</span> },
  { id: 'version', header: 'Version', accessorFn: (p) => p.version, cell: ({ row }) => <code className="font-mono text-caption text-muted">{row.original.version}</code> },
  { id: 'source', header: 'Seen by', accessorFn: (p) => p.source },
]

export function PagedList() {
  return (
    <Specimen title="List with pages" canvas={false} note="Toolbar: search and filters left, the primary action right. Footer: where you are left, ‹ Page 1 of 10 › right (the page text opens a box to jump) and the page size.">
      <DataTable caption="Gallery software" urlKey="gsw" data={PKGS} columns={PKG_COLS} actions={<Button variant="primary"><Plus />Add software</Button>} />
    </Specimen>
  )
}
