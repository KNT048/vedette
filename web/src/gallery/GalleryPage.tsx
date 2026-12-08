// The design-system gallery at /ui: every token and every shared component in each variant and state, on the real components, in
// light and dark. A reference for building pages; not part of the product's navigation.
import { useEffect, useState } from 'react'
import { Link } from 'react-router'
import {
  ArrowLeft, ArrowRight, ArrowUpDown, Check, Copy, Crosshair, Hash, Layers, Download, ExternalLink, Filter, Globe, Laptop, MoreHorizontal, Plus, Router as RouterIcon, Search, Server, ShieldCheck, Trash2,
} from 'lucide-react'
import { Logo } from '@/components/brand/Logo'
import { Button } from '@/components/ui/button'
import { Checkbox, RadioGroup, RadioItem } from '@/components/ui/checkbox'
import { Dialog, DialogContent, DialogFooter, DialogTrigger } from '@/components/ui/dialog'
import { DropdownMenu, DropdownMenuCheckboxItem, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuRadioGroup, DropdownMenuRadioItem, DropdownMenuSeparator, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { Field, Input, Select, Textarea } from '@/components/ui/input'
import { Segmented } from '@/components/ui/segmented'
import { Switch } from '@/components/ui/switch'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { Tooltip } from '@/components/ui/tooltip'
import { Card } from '@/components/common/Card'
import { Counter } from '@/components/common/Counter'
import { DataTable, type ColumnDef } from '@/components/common/DataTable'
import { Drawer, DrawerFacts, DrawerSection } from '@/components/common/Drawer'
import { FilterChips } from '@/components/common/FilterChips'
import { InfoTip } from '@/components/common/InfoTip'
import { KpiGrid, KpiTile } from '@/components/common/KpiTile'
import { CveRow, DeviceHeader, FixRow, ListFoot, ListHead, ListSection, ListSkeleton, ListTable, ShowMore } from '@/components/common/ListTable'
import { KeyValue, Notice, PageHeader, Section } from '@/components/common/PageHeader'
import { ListRow, RowList } from '@/components/common/ListParts'
import { Sparkline } from '@/components/common/Sparkline'
import { DistributionBar, Legend, Meter, Stat, StatGroup, type Part } from '@/components/common/Stat'
import { EmptyState, ErrorState, Loading } from '@/components/common/States'
import { Chip } from '@/components/common/StatusChip'
import { Tag } from '@/components/common/Tag'
import { TextAction, TextLink } from '@/components/common/TextLink'
import { CveList, ExploitedMarker, SeverityChip, StatusBadge, UrgencyGlyph, UrgencyMarker } from '@/components/common/status'
import { ApiError } from '@/lib/api'
import { FINDING_STATUSES, OPEN_FINDING_STATUSES } from '@/lib/statusCodes'
import { setTheme, useTheme, type ThemePref } from '@/lib/theme'
import { cn } from '@/lib/utils'
import { GSection, Labeled, Palette, Row, Specimen, type TokenGroup } from './specimens'
import { ComboSpecimen, DateSpecimen, Motion, PagedList, StatusSpecimen, SwitchSpecimen } from './fixes'

const SECTIONS = [
  ['principles', 'Principles'], ['colour', 'Colour'], ['type', 'Type'], ['shape', 'Shape and depth'], ['motion', 'Motion'], ['buttons', 'Buttons and links'],
  ['forms', 'Form controls'], ['overlays', 'Overlays'], ['status', 'Severity and status'], ['header', 'Page header'], ['filters', 'Filters'],
  ['lists', 'Lists'], ['tables', 'Tables and cards'], ['stats', 'Stats'], ['drawer', 'Drawer'], ['states', 'States and notices'],
] as const

const PALETTE: TokenGroup[] = [
  { title: 'Surfaces', tokens: [
    { name: 'paper', use: 'The page' }, { name: 'side', use: 'The sidebar' }, { name: 'surface', use: 'Cards, tables, dialogs' },
    { name: 'subtle', use: 'Header rows, bands' }, { name: 'sunken', use: 'Hover, fills' }, { name: 'selected', use: 'The chosen item' },
  ] },
  { title: 'Text and lines', tokens: [
    { name: 'ink', use: 'Primary text' }, { name: 'muted', use: 'Secondary text' }, { name: 'faint', use: 'Notes, column heads' },
    { name: 'rule', use: 'Hairlines' }, { name: 'rule-strong', use: 'Outlined tags, buttons' }, { name: 'control', use: 'Input edges, 3:1' },
  ] },
  { title: 'Accent', tokens: [
    { name: 'accent', use: 'Links, primary action' }, { name: 'accent-vivid', use: 'Bars, lines, current' }, { name: 'accent-soft', use: 'Selection, focus halo' },
  ] },
  { title: 'Exploited', tokens: [
    { name: 'exploited', use: 'Dots, the pulse ring' }, { name: 'exploited-deep', use: 'Under attack, destructive' }, { name: 'danger', use: 'Crimson text, errors' },
  ] },
  { title: 'Tones', tokens: [
    { name: 'warn', use: 'Needs a person' }, { name: 'ok', use: 'Done, healthy' }, { name: 'off', use: 'Off, none' },
  ] },
  { title: 'Severity', tokens: [
    { name: 'sev-critical', use: 'Critical' }, { name: 'sev-high', use: 'High' }, { name: 'sev-medium', use: 'Medium' },
    { name: 'sev-low', use: 'Low' }, { name: 'sev-none', use: 'None, info' }, { name: 'sev-unscored', use: 'No score (ring)' },
  ] },
]

const TYPE = [
  { cls: 'text-display font-semibold', name: 'display', spec: '30 / 36, 600', sample: '1,284 open findings' },
  { cls: 'text-xl font-semibold', name: 'xl', spec: '22 / 28, 620 (page-title)', sample: 'Findings' },
  { cls: 'text-lg font-semibold', name: 'lg', spec: '17 / 24, 600', sample: 'Update OpenSSH to 10.6' },
  { cls: 'text-base font-semibold', name: 'base', spec: '14 / 20, 600', sample: 'After that' },
  { cls: 'text-sm', name: 'sm', spec: '13 / 20, 400 (body)', sample: 'Do this first. It clears 2 CVEs, the worst rated high (8.1).' },
  { cls: 'text-meta text-muted', name: 'meta', spec: '12.5 / 18, 400', sample: '13 fixes clear everything open on 7 devices.' },
  { cls: 'text-caption text-faint', name: 'caption', spec: '12 / 16, 500', sample: 'Severity · Devices · CVEs' },
]

const LAYER_TONE: Record<string, string> = { under_attack: 'bg-exploited-deep', exploited: 'bg-exploited', public_exploit: 'bg-heat-3', critical_edge: 'bg-heat-4', update_recommended: 'bg-heat-5' }
const LAYER_WORD: Record<string, string> = { under_attack: 'Active attack', exploited: 'Exploited', public_exploit: 'Public exploit', critical_edge: 'Critical on edge', update_recommended: 'No known exploit' }
const urgency: Part[] = [['under_attack', 0], ['exploited', 5], ['public_exploit', 3], ['critical_edge', 1], ['update_recommended', 11]]
  .map(([k, v]) => ({ key: k as string, label: LAYER_WORD[k as string]!, value: v as number, tone: LAYER_TONE[k as string]! }))
const bands: Part[] = [
  { key: 'critical', label: 'Critical', value: 4, tone: 'bg-sev-critical' }, { key: 'high', label: 'High', value: 8, tone: 'bg-sev-high' },
  { key: 'medium', label: 'Medium', value: 3, tone: 'bg-sev-medium' }, { key: 'low', label: 'Low', value: 1, tone: 'bg-sev-low' },
  { key: 'unscored', label: 'No score', value: 4, tone: 'bg-sev-unscored' },
]
const trend = [6, 6, 7, 7, 7, 7, 8, 8, 8, 10, 10, 10, 11, 11, 11, 12, 12, 12, 14, 14, 15, 15, 16, 16, 17, 18, 18, 18, 19, 20]

type Fix = { key: string; title: string; note: string; status: (typeof OPEN_FINDING_STATUSES)[number]; score: number; band: 'critical' | 'high' | 'medium'; devices: string[]; count: number }
const FIXES: Fix[] = [
  { key: 'forti', title: 'Update FortiOS to 7.2.7', note: '7.2 installed', status: 'exploited', score: 9.8, band: 'critical', devices: ['FW-HQ'], count: 2 },
  { key: 'ssh', title: 'Update OpenSSH to 10.6', note: '10.2, 10.2p1 installed', status: 'exploited', score: 8.1, band: 'high', devices: ['BN340', 'Juniper Networks EX4200-48T'], count: 5 },
  { key: 'wp', title: 'Update WordPress to 7.1.5', note: '7.1.x installed', status: 'public_exploit', score: 8.5, band: 'high', devices: ['WEB01'], count: 1 },
  { key: 'java', title: 'Update Java 21 to 21.0.9', note: '21.0.7 installed', status: 'update_recommended', score: 5.5, band: 'medium', devices: ['PC-ACCOUNTS-01', 'DESKTOP-55UKKFV', 'DESKTOP-7QK2MPL'], count: 1284 },
]
const CVE_ROWS = [
  { cve: 'CVE-2024-21762', note: 'CISA KEV, 11 Feb 2026', status: 'exploited' as const, severity: { band: 'critical' as const, score: 9.8 } },
  { cve: 'CVE-2024-23113', note: 'CVSS 9.8, network, no login', status: 'critical_edge' as const, severity: { band: 'critical' as const, score: 9.8 } },
]

type Device = { name: string; ip: string; kind: string; risk: number }
const DEVICES: Device[] = [
  { name: 'FW-HQ', ip: '192.168.10.1', kind: 'Firewall', risk: 5 },
  { name: 'Juniper Networks EX4200-48T', ip: '192.168.10.3', kind: 'Switch', risk: 2 },
  { name: 'NAS-PHOTOS', ip: '192.168.10.21', kind: 'Storage', risk: 1 },
  { name: 'PC-ACCOUNTS-01', ip: '192.168.10.101', kind: 'Workstation', risk: 1284 },
]
const columns: ColumnDef<Device>[] = [
  { id: 'name', header: 'Name', accessorFn: (d) => d.name, cell: ({ row }) => <span className="font-medium text-ink">{row.original.name}</span> },
  { id: 'kind', header: 'Type', accessorFn: (d) => d.kind },
  { id: 'ip', header: 'Address', accessorFn: (d) => d.ip, cell: ({ row }) => <code className="font-mono text-caption text-muted">{row.original.ip}</code> },
  { id: 'risk', header: 'Open CVEs', accessorFn: (d) => d.risk, cell: ({ row }) => <span className="tabular-nums">{row.original.risk.toLocaleString('en-US')}</span> },
]

export default function GalleryPage() {
  const theme = useTheme()
  return (
    <div className="min-h-dvh bg-paper text-ink">
      <header className="sticky top-0 z-30 border-b border-rule bg-topbar backdrop-blur-md backdrop-saturate-150">
        <div className="mx-auto flex h-14 max-w-[1320px] items-center gap-3 px-4 sm:px-6">
          <Logo variant="mark" decorative className="h-5.5" />
          <span className="grid leading-4">
            <strong className="text-sm font-semibold tracking-tight">Vedette design system</strong>
            <span className="text-caption text-faint">Console, lean</span>
          </span>
          <div className="ml-auto flex items-center gap-2">
            <Segmented label="Theme" value={theme} onChange={(v: ThemePref) => setTheme(v)} options={[{ value: 'light', label: 'Light' }, { value: 'dark', label: 'Dark' }, { value: 'system', label: 'System' }]} />
            <Button asChild variant="ghost" size="sm" className="hidden sm:inline-flex"><Link to="/"><ArrowLeft />Back to the app</Link></Button>
          </div>
        </div>
      </header>
      <div className="mx-auto grid max-w-[1320px] gap-8 px-4 py-8 sm:px-6 lg:grid-cols-[200px_minmax(0,1fr)] lg:gap-12 lg:py-12">
        <Toc />
        <main className="grid min-w-0 gap-10">
          <Intro />
          <Colour />
          <Type />
          <Shape />
          <Motion />
          <Buttons />
          <Forms />
          <Overlays />
          <Status />
          <Header />
          <Filters />
          <Lists />
          <Tables />
          <Stats />
          <DrawerDemo />
          <States />
        </main>
      </div>
    </div>
  )
}

/** The table of contents: the section in view is marked, as Primer's and Geist's docs do. */
function Toc() {
  const [here, setHere] = useState<string>(SECTIONS[0][0])
  useEffect(() => {
    const seen = new Map<string, boolean>()
    const io = new IntersectionObserver((es) => {
      for (const e of es) seen.set(e.target.id, e.isIntersecting)
      const first = SECTIONS.find(([id]) => seen.get(id))
      if (first) setHere(first[0])
    }, { rootMargin: '-72px 0px -60% 0px' })
    for (const [id] of SECTIONS) { const el = document.getElementById(id); if (el) io.observe(el) }
    return () => io.disconnect()
  }, [])
  return (
    <nav aria-label="On this page" className="-mx-4 overflow-x-auto px-4 [scrollbar-width:none] lg:sticky lg:top-24 lg:mx-0 lg:self-start lg:overflow-visible lg:px-0">
      <p className="mb-2 hidden px-2.5 text-caption font-medium text-faint lg:block">On this page</p>
      <ol className="flex gap-1 lg:grid lg:gap-px">
        {SECTIONS.map(([id, name]) => (
          <li key={id}>
            <a href={`#${id}`} aria-current={here === id ? 'location' : undefined}
              className={cn('block whitespace-nowrap rounded-md px-2.5 py-1.5 text-sm text-muted no-underline hover:bg-sunken hover:text-ink lg:py-1', here === id && 'nav-current bg-surface text-ink dark:bg-sunken')}>{name}</a>
          </li>
        ))}
      </ol>
    </nav>
  )
}

function Intro() {
  const items = [
    { icon: Layers, h: 'One surface per idea', p: 'Content sits on hairline-framed surfaces over the page, never in nested cards. Depth is for what floats: menus, dialogs, the drawer.' },
    { icon: Crosshair, h: 'Colour carries meaning', p: 'Ink-navy and one cyan accent frame everything. Colour beyond them is information: severity dots, the crimson exploited marker, and four tones that always come with words.' },
    { icon: Hash, h: 'Each fact once', p: 'A number lives on its page, in tabular figures, and never truncates. Names may cut, with the full text on hover; counts never do.' },
  ]
  return (
    <section id="principles" aria-labelledby="principles-h" className="scroll-mt-20">
      <p className="text-meta font-medium text-accent">Design system</p>
      <h1 id="principles-h" className="mt-1 text-display font-semibold">Console, lean</h1>
      <p className="mt-2 max-w-[64ch] text-base font-normal text-muted">
        The tokens and components every Vedette screen is built from: a quiet frame of hairlines in which the one thing that matters, an exploited vulnerability on your network, is the only thing that glows.
      </p>
      <div className="mt-8 grid gap-px overflow-hidden rounded-lg border border-rule bg-rule md:grid-cols-3">
        {items.map(({ icon: I, h, p }) => (
          <div key={h} className="bg-surface p-5">
            <span aria-hidden className="grid size-8 place-items-center rounded-md bg-accent-soft text-accent"><I className="size-4" /></span>
            <p className="mt-3 text-base font-semibold">{h}</p>
            <p className="mt-1.5 text-sm text-muted">{p}</p>
          </div>
        ))}
      </div>
    </section>
  )
}

function Colour() {
  return (
    <GSection id="colour" title="Colour" lead="Both themes are designed, not inverted. Every text pair reaches WCAG AA, checked by a test that reads these tokens. Severity dots and the vivid accent are decoration beside words.">
      <div className="grid gap-4 xl:grid-cols-2">
        <Palette theme="light" groups={PALETTE} />
        <Palette theme="dark" groups={PALETTE} />
      </div>
    </GSection>
  )
}

function Type() {
  return (
    <GSection id="type" title="Type" lead="Inter Variable for everything, JetBrains Mono for identifiers (CVE ids, addresses, versions). Seven sizes, named by role; the style guard refuses any other.">
      <Specimen title="Scale" canvas={false} className="p-0 sm:p-0">
        <ul className="divide-y divide-rule">
          {TYPE.map((s) => (
            <li key={s.name} className="grid gap-1 px-5 py-4 sm:grid-cols-[150px_minmax(0,1fr)] sm:items-baseline sm:gap-6">
              <span className="grid">
                <code className="font-mono text-caption text-ink">text-{s.name}</code>
                <span className="text-caption text-faint">{s.spec}</span>
              </span>
              <span className={cn('min-w-0 [overflow-wrap:anywhere]', s.cls)}>{s.sample}</span>
            </li>
          ))}
          <li className="grid gap-1 px-5 py-4 sm:grid-cols-[150px_minmax(0,1fr)] sm:items-baseline sm:gap-6">
            <span className="grid"><code className="font-mono text-caption text-ink">font-mono</code><span className="text-caption text-faint">JetBrains Mono 400/500</span></span>
            <span className="font-mono text-meta text-ink">CVE-2024-21762 · 192.168.10.1 · 7.2.7</span>
          </li>
        </ul>
      </Specimen>
      <Specimen title="Figures" note="Counts and scores always set tabular-nums, so columns of numbers line up.">
        <Row className="gap-x-10">
          <Labeled label="tabular-nums"><span className="grid text-right text-base tabular-nums"><span>1,284</span><span>17</span><span>9.8</span></span></Labeled>
          <Labeled label="proportional"><span className="grid text-right text-base"><span>1,284</span><span>17</span><span>9.8</span></span></Labeled>
        </Row>
      </Specimen>
    </GSection>
  )
}

function Shape() {
  const radii = [['xs', '4', 'Keys, checkboxes'], ['sm', '5', 'Tags, chips'], ['md', '7', 'Buttons, inputs, nav'], ['lg', '10', 'Cards, tables, menus'], ['xl', '12', 'Dialogs, drawer']] as const
  return (
    <GSection id="shape" title="Shape and depth" lead="Radius grows with the size of the thing. Nothing in the page casts a shadow; only what floats above it does.">
      <div className="grid gap-6 md:grid-cols-2">
        <Specimen title="Radius">
          <Row className="gap-5">
            {radii.map(([n, px, use]) => (
              <Labeled key={n} label={`${n} · ${px} px`}>
                <span title={use} className={cn('block size-14 border border-rule-strong bg-surface', { xs: 'rounded-xs', sm: 'rounded-sm', md: 'rounded-md', lg: 'rounded-lg', xl: 'rounded-xl' }[n])} />
              </Labeled>
            ))}
          </Row>
        </Specimen>
        <Specimen title="Elevation">
          <Row className="gap-6">
            <Labeled label="Page: hairline"><span className="block h-16 w-24 rounded-lg border border-rule bg-surface" /></Labeled>
            <Labeled label="shadow-md: menus"><span className="block h-16 w-24 rounded-lg bg-surface shadow-md" /></Labeled>
            <Labeled label="shadow-lg: dialogs"><span className="block h-16 w-24 rounded-xl bg-surface shadow-lg" /></Labeled>
          </Row>
        </Specimen>
      </div>
      <Specimen title="Spacing" note="A 4 px grid. Rows are 40 px with 16 px side padding; sections breathe at 24 to 40 px.">
        <Row className="items-end gap-3">
          {[1, 2, 3, 4, 5, 6, 8, 10].map((n) => (
            <Labeled key={n} label={`${n * 4}`}><span className="block w-4 rounded-xs bg-accent-vivid/70" style={{ height: n * 4 }} /></Labeled>
          ))}
        </Row>
      </Specimen>
    </GSection>
  )
}

function Buttons() {
  return (
    <GSection id="buttons" title="Buttons and links" lead="One primary action per surface. Destructive actions are separate and confirm first. A link goes somewhere; a text action changes what is shown.">
      <Specimen title="Variants" note="32 px from sm (36 px on a phone, for a finger); sm is 28 px.">
        <div className="grid gap-5">
          <Row>
            <Button variant="primary"><Plus />Add a device</Button>
            <Button>Export CSV</Button>
            <Button variant="ghost"><Filter />Filters</Button>
            <Button variant="danger"><Trash2 />Delete</Button>
            <Button variant="link">Open the run</Button>
          </Row>
          <Row>
            <Button variant="primary" size="sm">Open the fix<ArrowRight /></Button>
            <Button size="sm"><Download />Export</Button>
            <Button variant="ghost" size="sm">Show fewer</Button>
            <Tooltip content="More actions" side="top"><Button variant="ghost" size="icon" aria-label="More actions"><MoreHorizontal /></Button></Tooltip>
            <Tooltip content="Copy the CVE id" side="top"><Button size="icon" aria-label="Copy the CVE id"><Copy /></Button></Tooltip>
          </Row>
        </div>
      </Specimen>
      <Specimen title="States">
        <Row>
          <Labeled label="Disabled"><Button variant="primary" disabled>Save</Button></Labeled>
          <Labeled label="Busy"><Button variant="primary" busy busyLabel="Saving…">Save</Button></Labeled>
          <Labeled label="Uses AI tokens"><Button ai>Ask AI</Button></Labeled>
          <Labeled label="Secondary, disabled"><Button disabled>Export CSV</Button></Labeled>
        </Row>
      </Specimen>
      <Specimen title="Link and text action">
        <div className="grid gap-3 text-sm">
          <p className="text-muted">In running text a link is underlined: read the <TextLink to="/help">how-to guide</TextLink> or the <TextLink href="https://nvd.nist.gov/vuln/detail/CVE-2024-21762">NVD record</TextLink>.</p>
          <Row>
            <TextLink to="/findings">All findings</TextLink>
            <TextAction>Show all 421</TextAction>
            <TextAction quiet>Show fewer</TextAction>
          </Row>
        </div>
      </Specimen>
    </GSection>
  )
}

function Forms() {
  const [seg, setSeg] = useState<'fix' | 'device'>('fix')
  const [on, setOn] = useState(true)
  return (
    <GSection id="forms" title="Form controls" lead="Edges reach 3:1 against the surface. Focus is the accent edge with a soft halo. A select draws the theme's chevron, never the system's.">
      <div className="grid gap-6 md:grid-cols-2">
        <Specimen title="Text">
          <div className="grid gap-4">
            <Field label="Organization name" htmlFor="g-org" hint="Shown in the sidebar, reports and alert messages."><Input id="g-org" defaultValue="Sample Company" /></Field>
            <Field label="Device name" htmlFor="g-dev" error="A device with this name already exists."><Input id="g-dev" defaultValue="FW-HQ" /></Field>
            <Field label="Search" htmlFor="g-search"><Input id="g-search" type="search" placeholder="CVE, device or software" /></Field>
            <Field label="Disabled" htmlFor="g-dis"><Input id="g-dis" disabled defaultValue="192.168.10.250" /></Field>
          </div>
        </Specimen>
        <Specimen title="Choice">
          <div className="grid gap-4">
            <Field label="Role" htmlFor="g-tz" hint="A native select for a short list; more than about 10 options take the combobox."><Select id="g-tz" defaultValue="operator"><option value="viewer">Viewer</option><option value="operator">Operator</option><option value="admin">Admin</option></Select></Field>
            <Field label="Note" htmlFor="g-note" hint="Required when you mark a finding not relevant."><Textarea id="g-note" placeholder="Why it does not apply" /></Field>
            <Row className="gap-6">
              <label className="flex items-center gap-2 text-sm"><Checkbox defaultChecked />Checked</label>
              <label className="flex items-center gap-2 text-sm"><Checkbox />Unchecked</label>
              <label className="flex items-center gap-2 text-sm"><Checkbox checked="indeterminate" />Some</label>
              <label className="flex items-center gap-2 text-sm text-faint"><Checkbox disabled />Disabled</label>
            </Row>
            <RadioGroup defaultValue="a" className="flex gap-6">
              <label className="flex items-center gap-2 text-sm"><RadioItem value="a" />Every hour</label>
              <label className="flex items-center gap-2 text-sm"><RadioItem value="b" />Every day</label>
            </RadioGroup>
            <Row className="gap-6">
              <label className="flex items-center gap-2 text-sm"><Switch checked={on} onCheckedChange={setOn} />Alerts {on ? 'on' : 'off'}</label>
              <label className="flex items-center gap-2 text-sm"><Switch />Off</label>
              <label className="flex items-center gap-2 text-sm text-faint"><Switch disabled defaultChecked />Disabled</label>
            </Row>
          </div>
        </Specimen>
      </div>
      <ComboSpecimen />
      <DateSpecimen />
      <SwitchSpecimen />
      <Specimen title="Segmented and tabs" note="Segmented switches a view or a window; tabs hold real panels.">
        <div className="grid gap-6">
          <Segmented label="Group by" value={seg} onChange={setSeg} options={[{ value: 'fix', label: 'By fix' }, { value: 'device', label: 'By device' }]} />
          <Tabs defaultValue="devices">
            <TabsList><TabsTrigger value="devices">Devices</TabsTrigger><TabsTrigger value="review" className="inline-flex items-center gap-1.5">To review <Counter count={2} /></TabsTrigger><TabsTrigger value="sources">Sources</TabsTrigger></TabsList>
            <TabsContent value="devices"><p className="text-sm text-muted">37 devices, 2 not added yet.</p></TabsContent>
            <TabsContent value="review"><p className="text-sm text-muted">Two devices wait for your answer.</p></TabsContent>
            <TabsContent value="sources"><p className="text-sm text-muted">Passive, SNMP, the agent and scans.</p></TabsContent>
          </Tabs>
        </div>
      </Specimen>
    </GSection>
  )
}

function Overlays() {
  const [sort, setSort] = useState('urgent')
  return (
    <GSection id="overlays" title="Overlays" lead="Menus and popovers float at shadow-md and fade in with a 4 px lift; dialogs at shadow-lg over a scrim, scaling up from 96%. Tooltips are inverted ink, for the names of icon-only controls.">
      <Specimen title="Dialog, menu, tooltip, ⓘ">
        <Row>
          <Dialog>
            <DialogTrigger asChild><Button variant="danger"><Trash2 />Delete device…</Button></DialogTrigger>
            <DialogContent title="Delete NAS-PHOTOS?" description="Its findings and history go with it. This cannot be undone.">
              <p className="text-sm text-muted">The device comes back as a new device if Vedette sees it on the network again.</p>
              <DialogFooter><Button>Cancel</Button><Button variant="danger">Delete device</Button></DialogFooter>
            </DialogContent>
          </Dialog>
          <DropdownMenu>
            <DropdownMenuTrigger asChild><Button variant="ghost"><ArrowUpDown />Most urgent</Button></DropdownMenuTrigger>
            <DropdownMenuContent align="start">
              <DropdownMenuLabel>Order inside each urgency</DropdownMenuLabel>
              <DropdownMenuRadioGroup value={sort} onValueChange={setSort}>
                <DropdownMenuRadioItem value="urgent">Most urgent</DropdownMenuRadioItem>
                <DropdownMenuRadioItem value="score">Highest score</DropdownMenuRadioItem>
                <DropdownMenuRadioItem value="size">Most CVEs</DropdownMenuRadioItem>
              </DropdownMenuRadioGroup>
              <DropdownMenuSeparator />
              <DropdownMenuCheckboxItem checked>Show handled</DropdownMenuCheckboxItem>
              <DropdownMenuItem><Download />Export CSV</DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
          <Tooltip content="Copy the CVE id" side="top"><Button variant="ghost" size="icon" aria-label="Copy the CVE id"><Copy /></Button></Tooltip>
          <span className="inline-flex items-center gap-1 text-sm">Threat data<InfoTip topic="Threat data">Vedette checks CISA's list of exploited vulnerabilities every hour and matches it against the software on your devices. Nothing is sent out.</InfoTip></span>
        </Row>
      </Specimen>
      <StatusSpecimen />
    </GSection>
  )
}

function Status() {
  return (
    <GSection id="status" title="Severity and status" lead="Severity says how bad a vulnerability is in general; urgency says how urgent it is here. They are separate components and never stand in for each other.">
      <Specimen title="Severity chip" note="A dot, the band in words, the CVSS score in tabular figures. Never colour alone; no score is never 0.">
        <Row className="gap-x-6">
          <SeverityChip severity={{ band: 'critical', score: 9.8, version: '3.1', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }} />
          <SeverityChip severity={{ band: 'high', score: 8.1 }} />
          <SeverityChip severity={{ band: 'medium', score: 5.5 }} />
          <SeverityChip severity={{ band: 'low', score: 3.1 }} />
          <SeverityChip severity={{ band: 'none', score: 0 }} />
          <SeverityChip severity={null} />
          <SeverityChip severity={{ band: 'critical', score: 9.8, version: '3.1', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }} detail />
        </Row>
      </Specimen>
      <Specimen title="Urgency" note="The exploited marker is the only crimson in the product; under attack is the same marker, filled and pulsing. Layers 3 and 4 are neutral tags, layer 5 quiet words. A row leads with the glyph.">
        <div className="grid gap-5">
          <Row>
            {OPEN_FINDING_STATUSES.map((s) => <UrgencyMarker key={s} status={s} />)}
          </Row>
          <Row className="gap-x-6">
            {OPEN_FINDING_STATUSES.map((s) => <Labeled key={s} label={LAYER_WORD[s]!}><UrgencyGlyph status={s} /></Labeled>)}
          </Row>
          <Row><ExploitedMarker>2 exploited</ExploitedMarker><ExploitedMarker attack>1 under attack</ExploitedMarker></Row>
        </div>
      </Specimen>
      <Specimen title="Status badge" note="One badge for a finding's or a device's status, everywhere. Its meaning is the hover text.">
        <Row>
          {FINDING_STATUSES.map((s) => <StatusBadge key={s} code={s} />)}
          <StatusBadge code="possible" count={3} />
          <StatusBadge code="accepted" until="2027-03-03" />
        </Row>
      </Specimen>
      <Specimen title="Tag, chip, counter" note="The neutral tag is the default; a toned chip keeps its fixed meaning and always has words.">
        <div className="grid gap-4">
          <Row>
            <Tag>Not added</Tag><Tag icon={Globe}>Reachable from the internet</Tag><Tag icon={RouterIcon}>Firmware</Tag>
            <Tag tone="accent">Preview</Tag><Tag tone="ok" icon={Check}>Confirmed</Tag><Tag tone="warn">Needs your answer</Tag><Tag tone="danger">Failed</Tag>
          </Row>
          <Row>
            <Chip tone="danger" shape="solid">Live</Chip><Chip tone="warn" shape="dashed">Older build</Chip><Chip tone="off">Off</Chip>
            <span className="inline-flex items-center gap-2 text-sm">To review <Counter count={2} /></span>
            <span className="inline-flex items-center gap-2 text-sm">Waiting <Counter count={14} tone="danger" label="waiting for you" /></span>
          </Row>
        </div>
      </Specimen>
    </GSection>
  )
}

function Header() {
  const [by, setBy] = useState<'fix' | 'device'>('fix')
  return (
    <GSection id="header" title="Page header" lead="The title, one line that says what the page holds, and the page's actions with its view switch on the right. A detail page adds its parents above; a headline page leads with the marker and why.">
      <Specimen title="List page">
        <PageHeader title="Findings" meta="13 fixes clear everything open on 7 devices, most urgent first."
          actions={<><Segmented label="Group by" value={by} onChange={setBy} options={[{ value: 'fix', label: 'By fix' }, { value: 'device', label: 'By device' }]} /><Button><Download />Export CSV</Button></>} />
      </Specimen>
      <Specimen title="Detail page">
        <PageHeader title="FW-HQ" breadcrumbs={[{ label: 'Devices', to: '/devices' }]} meta="Fortinet FortiGate 60F, FortiOS 7.2 · 192.168.10.1"
          actions={<><Button>Check now</Button><Button variant="ghost" size="icon" aria-label="More actions"><MoreHorizontal /></Button></>} />
      </Specimen>
      <Specimen title="Headline">
        <PageHeader lead={<><ExploitedMarker /><span>Rapid7 reported it yesterday</span></>}
          title={<>Update OpenSSH to 10.6 <span className="text-faint">on BN340</span></>}
          meta="Do this first. It clears 2 CVEs, the worst rated high (8.1). Version 10.2 is installed now."
          actions={<Button variant="primary">Open the fix<ArrowRight /></Button>} />
      </Specimen>
    </GSection>
  )
}

function Filters() {
  const [layer, setLayer] = useState('all')
  const [q, setQ] = useState('')
  return (
    <GSection id="filters" title="Filters" lead="One filter as chips with their counts inside; choosing the chosen one again goes back to all. On a phone the row scrolls inside itself.">
      <Specimen title="Filter chips and search">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <FilterChips label="Filter by urgency" value={layer} onChange={setLayer} options={[
            { value: 'all', label: 'All', count: 20 }, { value: 'exploited', label: 'Exploited', count: 5, exploited: true }, { value: 'public', label: 'Public exploit', count: 3 },
            { value: 'edge', label: 'Critical on edge', count: 1 }, { value: 'none', label: 'No known exploit', count: 11 },
          ]} />
          <div className="relative w-full sm:w-64">
            <Search aria-hidden className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-faint" />
            <Input type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="CVE, device or software" aria-label="Filter findings" className="pl-8" />
          </div>
        </div>
      </Specimen>
    </GSection>
  )
}

function Lists() {
  const [open, setOpen] = useState<Set<string>>(new Set(['forti']))
  const [active, setActive] = useState<string | null>('CVE-2024-21762')
  const [shown, setShown] = useState(6)
  const toggle = (k: string) => setOpen((s) => { const n = new Set(s); if (n.has(k)) n.delete(k); else n.add(k); return n })
  return (
    <GSection id="lists" title="Lists" lead="The hairline list: 40 px rows on one grid, so fix rows and CVE rows line up across By fix, By device and Home. Urgency is said once in a section band; each row carries its glyph. On a phone each row becomes two lines.">
      <Specimen title="By fix" canvas={false} className="p-0 sm:p-0 lg:p-4">
        <ListTable label="Findings by fix">
          <ListHead first="Fix" />
          {FIXES.map((f, i) => (
            <div key={f.key}>
              {i === 0 || FIXES[i - 1]!.status !== f.status ? <ListSection status={f.status} /> : null}
              <FixRow title={f.title} note={f.note} status={f.status} severity={{ band: f.band, score: f.score }} devices={f.devices} count={f.count} open={open.has(f.key)} onToggle={() => toggle(f.key)}>
                {(f.key === 'forti' ? CVE_ROWS : CVE_ROWS.slice(0, 1).map((r) => ({ ...r, status: f.status }))).map((r) => (
                  <CveRow key={r.cve} cve={r.cve} note={r.note} status={r.status} severity={r.severity} active={active === r.cve} onOpen={() => setActive(r.cve)} />
                ))}
                {f.count > 6 ? <ShowMore shown={Math.min(shown, f.count)} total={f.count} expanded={shown > 6} onAll={() => setShown(56)} onMore={() => setShown((n) => n + 50)} onFewer={() => setShown(6)} /> : null}
              </FixRow>
            </div>
          ))}
          <ListFoot><Button size="sm">Show 30 more fixes</Button><span>43 fixes in this view</span></ListFoot>
        </ListTable>
      </Specimen>
      <Specimen title="By device" canvas={false} className="p-0 sm:p-0 lg:p-4">
        <ListTable label="Findings by device" devices={false}>
          <ListHead first="Fix" devices="" />
          <DeviceHeader icon={Server} name="FW-HQ" kind="Firewall" address="192.168.10.1" status="exploited" count={5} />
          <FixRow title="Update FortiOS to 7.2.7" note="7.2 installed" status="exploited" severity={{ band: 'critical', score: 9.8 }} count={2} open={false} onToggle={() => {}} />
          <DeviceHeader icon={Laptop} name="DESKTOP-55UKKFV" kind="Laptop" address="192.168.10.140" status="public_exploit" tags={<Tag>Not added</Tag>} count={1284} />
          <FixRow title="Update Java 21 to 21.0.9" note="21.0.7 installed" status="update_recommended" severity={{ band: 'medium', score: 5.5 }} count={1284} open={false} onToggle={() => {}} />
        </ListTable>
      </Specimen>
      <Specimen title="Row list" note="The list of cards for records with their own actions (a review queue, a device's fixes): rank, toggle, title, note, badges, two quiet lines, actions on the right.">
        <RowList boxed label="Fixes to review">
          <ListRow rank={1} title="Update OpenSSH to 10.6" sub="BN340, 10.2 installed" badges={<StatusBadge code="exploited" />}
            meta={['Exploited: Rapid7 (7 Dec 2026); not yet in CISA KEV', <CveList key="c" label="CVEs" items={[{ cve: 'CVE-2026-123890', severity: { band: 'high', score: 8.1 } }, { cve: 'CVE-2025-26465', severity: { band: 'medium', score: 6.8 } }]} />]}
            actions={<><Button size="sm">Close…</Button><Button size="sm" variant="ghost" aria-label="More actions" className="px-1.5"><MoreHorizontal /></Button></>} />
          <ListRow rank={2} toggle={{ open: false, onToggle: () => {}, label: 'Show the CVEs of this fix' }} title="Install KB5055521 on Windows Server 2016" sub="SRV-AD" badges={<StatusBadge code="exploited" />}
            meta={['Exploited: Microsoft, CISA KEV (22 May 2026); fix by 12 Jun 2026']} actions={<Button size="sm">Close…</Button>} />
        </RowList>
      </Specimen>
      <Specimen title="Loading" canvas={false} className="p-0 sm:p-0 lg:p-4">
        <ListTable label="Loading findings"><ListHead first="Fix" /><ListSkeleton rows={4} /></ListTable>
      </Specimen>
    </GSection>
  )
}

function Tables() {
  return (
    <GSection id="tables" title="Tables and cards" lead="A table is its own card: hairline frame, a quiet header row, 40 px rows. A row that opens never does so while text in it is selected.">
      <Specimen title="Data table" canvas={false}>
        <DataTable caption="Gallery devices" urlKey="gallery" data={DEVICES} columns={columns} summary="4 devices, 1 not added yet" rowTone={(d) => (d.risk >= 5 && d.risk < 100 ? 'danger' : undefined)} />
      </Specimen>
      <PagedList />
      <div className="grid gap-6 md:grid-cols-2">
        <Specimen title="Card">
          <Card title="Terms of use" actions={<Button size="sm">Read the terms</Button>}>
            <KeyValue items={[{ label: 'Accepted by', value: 'admin@acme.example' }, { label: 'On', value: '8 Nov 2026, 11:24' }, { label: 'Version', value: <code className="font-mono text-caption">2026-11-26</code> }]} />
          </Card>
        </Specimen>
        <Specimen title="Section">
          <Section title="Exploit signals" description="Where the evidence of attacks comes from." actions={<TextLink to="/findings">All findings</TextLink>}>
            <Row><Tag>CISA KEV <b className="tabular-nums">4</b></Tag><Tag>Rapid7 <b className="tabular-nums">1</b></Tag><Tag>Microsoft <b className="tabular-nums">1</b></Tag></Row>
          </Section>
        </Specimen>
      </div>
    </GSection>
  )
}

function Stats() {
  return (
    <GSection id="stats" title="Stats" lead="Figures that answer the page's question, in one surface split by hairlines. The figure is the display size; the distribution under it explains it.">
      <Specimen title="Stat group" canvas={false}>
        <StatGroup label="Your posture" className="md:grid-cols-[1.7fr_1fr_1fr]">
          <Stat label="Open findings" value="20" trend={<><span className="w-36"><Sparkline values={trend} label="Open findings: 6 a month ago, 20 now" point={(i) => `Day ${i + 1}: ${trend[i]} open`} /></span><span>+14 in 30 days</span></>}>
            <DistributionBar label="Open findings by urgency" parts={urgency} />
            <Legend parts={urgency.filter((p) => p.value > 0)} onPick={() => {}} hot={(k) => k === 'exploited'} />
          </Stat>
          <Stat label="By severity" value="20" unit="CVEs">
            <DistributionBar label="Open findings by severity" parts={bands} />
            <Legend grid parts={bands} />
          </Stat>
          <Stat label="Devices affected" value="7" unit="of 32 devices" foot="Cleared by 13 fixes, 5 for exploited vulnerabilities">
            <Meter value={7} max={32} />
          </Stat>
        </StatGroup>
      </Specimen>
      <Specimen title="KPI strip" canvas={false}>
        <KpiGrid label="Today at a glance" className="mb-0 sm:grid-cols-4">
          <KpiTile value={5} tone="danger" label="exploited findings" to="/findings" />
          <KpiTile value="1,284" label="CVEs to update" />
          <KpiTile value={32} label="devices watched" sub={<span>2 not added yet</span>} />
          <KpiTile value={0} tone="ok" label="incidents open" />
        </KpiGrid>
      </Specimen>
    </GSection>
  )
}

function DrawerDemo() {
  const [open, setOpen] = useState(false)
  return (
    <GSection id="drawer" title="Drawer" lead="The detail of a row, on a sheet from the right: a fixed header with what identifies the item, a body that scrolls. It fills the screen on a phone.">
      <Specimen title="Detail sheet">
        <Row>
          <Button variant="primary" onClick={() => setOpen(true)}>Open CVE-2024-21762</Button>
          <span className="text-meta text-faint">Esc, the scrim or ✕ close it; focus returns here.</span>
        </Row>
        <Drawer open={open} onOpenChange={setOpen} label="CVE-2024-21762 on FW-HQ" title={<code className="font-mono font-medium">CVE-2024-21762</code>}
          headerActions={<Tooltip content="Copy the CVE id" side="bottom"><Button variant="ghost" size="icon" aria-label="Copy the CVE id" className="size-8 sm:size-8"><Copy /></Button></Tooltip>}
          meta={<><SeverityChip severity={{ band: 'critical', score: 9.8 }} /><ExploitedMarker /><span className="inline-flex items-center gap-1.5 text-sm"><Server aria-hidden className="size-3.5 text-faint" /><b className="font-medium">FW-HQ</b></span></>}>
          <DrawerSection title="What to do first">
            <p className="text-lg font-semibold">Update FortiOS to 7.2.7</p>
            <p className="mt-1.5 flex flex-wrap items-center gap-1.5 text-sm"><span className="text-faint">Installed</span><code className="font-mono text-meta">FortiOS 7.2</code><ArrowRight aria-hidden className="size-3.5 text-faint" /><span className="text-faint">fixed in</span><code className="font-mono text-meta text-accent">7.2.7</code></p>
            <div className="mt-4 flex flex-wrap items-center gap-2.5"><Button variant="primary" asChild><a href="https://www.fortiguard.com/psirt" target="_blank" rel="noreferrer noopener">Open the fix instructions<ExternalLink /></a></Button><Tag>Firmware</Tag></div>
          </DrawerSection>
          <DrawerSection title="Why it matters">
            <DrawerFacts items={[{ label: 'Exploited', value: 'CISA KEV, 11 Feb 2026' }, { label: 'How it is reached', value: 'Over the network, no login needed, no click needed' }, { label: 'Deadline', value: <span className="text-danger">The CISA deadline passed on 18 Feb 2026</span> }]} />
          </DrawerSection>
          <DrawerSection title="Evidence">
            <DrawerFacts items={[{ label: 'Status', value: <span className="inline-flex items-center gap-1.5"><ShieldCheck aria-hidden className="size-3.5 text-ok" />Confirmed: the device reports this version</span> }, { label: 'First found', value: '22 Jan 2026' }, { label: 'Last matched', value: '2 hours ago' }]} />
          </DrawerSection>
        </Drawer>
      </Specimen>
    </GSection>
  )
}

function States() {
  return (
    <GSection id="states" title="States and notices" lead="Empty is an invitation to act; loading keeps the shape of what is coming; an error says what is wrong and how to fix it, and does not apologise.">
      <div className="grid gap-6 md:grid-cols-2">
        <Specimen title="Empty">
          <EmptyState icon={ShieldCheck} title="Nothing to fix right now" action={<Button size="sm">Clear filters</Button>}>Vedette checks your devices against the exploited lists every hour and tells you when that changes.</EmptyState>
        </Specimen>
        <Specimen title="Empty, first run">
          <EmptyState art="no-devices" title="No devices yet" action={<Button variant="primary" size="sm"><Plus />Add a device</Button>}>Scan the network or add one by hand.</EmptyState>
        </Specimen>
        <Specimen title="Loading"><Loading rows={3} /></Specimen>
        <Specimen title="Error">
          <div className="grid gap-3">
            <ErrorState error={new ApiError(503, 'unavailable', 'The box did not answer in time.')} onRetry={() => {}} />
            <ErrorState error={new ApiError(404, 'not_found', 'No device has the id d-404.')} />
          </div>
        </Specimen>
      </div>
      <Specimen title="Notice" note="Slim, one line, the tone's icon. The two-step sign-in ask and the box's warnings use it.">
        <div className="grid">
          <Notice tone="warn" title="Turn on two-step sign-in for this admin account" actions={<><Button size="sm" variant="primary">Turn on two-step sign-in</Button><Button size="sm" variant="ghost">Remind me in 30 days</Button></>}>With two-step sign-in, a leaked password is not enough to sign in.</Notice>
          <Notice tone="danger" title="Vedette 1.0.0, which this box runs, has been withdrawn">Update to 1.0.1 now. <TextLink to="/settings/updates">Open Updates</TextLink></Notice>
          <Notice tone="accent" title="Vedette changed an SNMP setting by itself" actions={<Button size="sm">Dismiss</Button>}>The credential covered no device that had answered SNMP.</Notice>
          <Notice tone="off" title="Intrusion detection is off" className="mb-0">Turn it on in Settings, Modules.</Notice>
        </div>
      </Specimen>
    </GSection>
  )
}
