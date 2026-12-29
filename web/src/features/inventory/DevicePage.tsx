import { memo, useEffect, useMemo, useState, type ReactNode } from 'react'
import { useLocation, useNavigate, useParams, useSearchParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { EyeOff, GitMerge, MoreHorizontal, Pencil, Plus, RefreshCw, ShieldCheck, Trash2, Undo2, Wrench } from 'lucide-react'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { Breadcrumbs } from '@/components/common/Breadcrumbs'
import { Card } from '@/components/common/Card'
import { Notice, PageHeader } from '@/components/common/PageHeader'
import { InfoTip } from '@/components/common/InfoTip'
import { PageTabs } from '@/components/common/PageFrame'
import { DataTable, type ColumnDef } from '@/components/common/DataTable'
import { EmptyState, ErrorState, Loading, ModuleOff, RequireModule } from '@/components/common/States'
import { SourceBadge } from '@/components/common/SourceBadge'
import { Slot } from '@/components/common/Slot'
import { Chip } from '@/components/common/StatusChip'
import { Tag } from '@/components/common/Tag'
import { TextLink } from '@/components/common/TextLink'
import { Button } from '@/components/ui/button'
import { Field, Input, Textarea, Label, CopyButton } from '@/components/ui/input'
import { Dialog, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { api, ApiError } from '@/lib/api'
import { fmtDate, fmtDateTime, fmtRelative, rawProductLine } from '@/lib/format'
import { useCan } from '@/lib/session'
import type { AssetKind, Service } from '@/lib/types'
import { categoryLabel, categoryOf, kindLabel } from '@/lib/deviceTypes'
import { AddDeviceDialog } from './AddDeviceDialog'
import { useAgentReport, useAskReport, useDevice, useDeviceAction } from './api'
import { askErrorText, outdatedText } from './agentProgram'
import { DetectedNotice } from './DetectedNotice'
import { SuggestionCard } from './SuggestionCard'
import { AppliedLine, NotConfirmed } from './AppliedLine'
import { IdentityTextDialog, type TextField } from './IdentityText'
import { LastChange } from './LastChange'
import { useOutcomeWords } from '@/components/common/ActionResult'
import { EditButton, Identity, KindDialog, OsDialog, OsValue, ResultLine } from './IdentityEdit'
import { focusResult, useIdentityOutcome, type IdentityOutcome } from './identityOutcome'
import { follow, type WithOutcome } from '@/lib/outcomeFollow'
import { PairsLine } from './PairsLine'
import { CheckCard, CheckedWhen, FirstMatchNote, NoFindings, pageBadge, useCheckEnded, type AddWith } from './CheckState'
import { useScanning } from '@/features/scanning/api'
import { factsOf, scanRefusal } from '@/features/scanning/canScan'
import { DeviceScanning } from './DeviceScanning'
import { useModuleEnabled } from '@/lib/modules'
import { needsByLine, needsRank, OsNeeds, SoftwareNeeds, useSoftwareNeeds } from '@/features/findings/SoftwareNeeds'
import { useDeviceFindingsSummary, type DeviceFindingsSummary } from '@/features/findings/DevicePanel'
import { OpenList, type OpenState } from '@/features/findings/OpenList'
import { FindingDrawer } from '@/features/findings/FindingDrawer'
import { DevicePossible, usePossibleCheckWatch } from '@/features/findings/Possible'
import { needsPerson, useDeviceCards, useHandledList, usePossibleCounts } from '@/features/findings/api'
import { useFixTitle } from '@/features/findings/parts'
import { clearsOf, useStepWords } from '@/features/findings/rest'
import { OPEN_FINDING_STATUSES } from '@/lib/statusCodes'
import { AskAboutLink } from '@/features/ai/AskAboutLink'
import { CheckWithAiButton } from '@/features/findings/CheckWithAi'
import { DeleteDialog, seenAtOf } from './DeleteDialog'
import { VersionDialog } from './VersionDialog'
import { EnteredNote } from './EnteredNote'
import { ReplacedNote } from './ReplacedNote'
import { NotInstalledDialog } from './NotInstalledDialog'
import { shownKind } from './kinds'
import { badUserName, declaredSoftwareOnly, hasSourcesCard, namedByApplied, nameOf, neverSeen } from './nameOf'
import { DeviceSources } from './DeviceSources'
import { DeviceIncidents } from './DeviceIncidents'
import { PossibleSameNotice } from './SameDevice'
import { AddressesSection } from './AddressesSection'
import { MergeFlow } from './MergeDialog'
import { BoxNotice } from './BoxNotice'
import { IgnoreDialog, IgnoredNotice } from './IgnoreDevice'
import type { AlsoSeen, DeviceDetail, DevicesResponse, Observation, SoftwareLine } from './types'
import { InfoLine } from '@/components/common/InfoLine'
import { DeviceBadge, RiskMarker, riskDescription, riskWord, type DeviceCheckValue } from './RiskMarker'
import { errorText } from '@/lib/errorText'

const ONE = { offset: 0, limit: 1 }

/** The device page's name: the naming rule over the maker and model the page shows (INV-26, INV-67), in its title, dialogs and toasts. */
const pageName = (d: DeviceDetail) => nameOf({ ...d.asset, applied: d.applied }, kindLabel(d.asset.kind))
/** The address key of the Findings tab's search text (as before). */
const FINDINGS_Q = 'device-findings.q'
/** Where the parts of the old Overview tab went, by their anchor. */
/** The device's query string with `tab` set to `id`: the other parameters stay. */
const tabSearch = (params: URLSearchParams, id: string) => { const p = new URLSearchParams(params); p.set('tab', id); return `?${p}` }

const OVERVIEW_PART: Record<string, string> = { sources: 'checks', 'scan-settings': 'checks', addresses: 'observations', obs: 'observations' }

/** The device's type, where it came from, what a trusted source reads instead, and the rules' guess while it is unknown. The type is
 *  changed in its Edit dialog (IdentityEdit.tsx); the guess is confirmed in one click. Either change says what it did to the findings. */
function KindField({ d, out }: { d: DeviceDetail; out: IdentityOutcome }) {
  const { t } = useTranslation(['inventory', 'findings', 'scanning'])
  const can = useCan('operator')
  const needRole = can ? undefined : t('common:needRole', { role: t('common:role.operator') })
  const a = d.asset
  const guess = a.kind === 'unknown' ? a.guess : null
  const path = `/inventory/devices/${encodeURIComponent(a.id)}`
  const pick = useMutation({
    mutationFn: (kind: AssetKind) => out.run({ field: 'kind', lead: t('detail.kindSaved', { kind: kindLabel(kind) }), write: () => api.patch<WithOutcome>(path, { kind }).then(follow) }),
    onSuccess: () => focusResult('kind'), onError: (e) => toast.error(errorText(e)),
  })
  return (
    <div className="grid gap-1.5">
      <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
        <span data-testid="device-kind">{kindLabel(a.kind)}</span>
        {a.kind !== 'unknown' ? <span className="text-caption text-muted">{categoryLabel(categoryOf(a.kind))}</span> : null}
        {a.kind_source ? <span className="text-caption text-muted">{t('detail.kindFrom')} <SourceBadge source={a.kind_source} /></span> : null}
      </span>
      <DetectedNotice d={d} field="kind" out={out} />
      {guess ? (
        <div className="grid gap-1.5 rounded-md bg-subtle p-3" data-testid="kind-guess">
          <div className="flex items-start gap-1">
            <p className="text-sm">
              <span className="font-medium">{t('guess.title', { kind: kindLabel(guess.kind), category: categoryLabel(categoryOf(guess.kind)) })}</span>
              {guess.model ? <span className="text-muted"> {t('guess.model', { model: guess.model })}</span> : null}
            </p>
            <InfoTip topic={t('guess.topic')}><p>{t('guess.hint')}</p>{guess.alternatives?.length ? <p>{t('guess.alternativesInfo')}</p> : null}</InfoTip>
          </div>
          <p className="text-meta text-muted [overflow-wrap:anywhere]">{guess.evidence}</p>
          {guess.alternatives?.length ? <p className="text-caption text-muted">{t('guess.alternatives', { list: guess.alternatives.map(kindLabel).join(', ') })}</p> : null}
          <span className="flex flex-wrap gap-2">
            <Button size="sm" disabled={!can || pick.isPending} busy={pick.isPending && pick.variables === guess.kind} busyLabel={t('common:busy.saving')} title={needRole} onClick={() => pick.mutate(guess.kind)}>{t('guess.confirm', { kind: kindLabel(guess.kind) })}</Button>
            {(guess.alternatives ?? []).map((k) => <Button key={k} size="sm" variant="ghost" disabled={!can || pick.isPending} busy={pick.isPending && pick.variables === k} busyLabel={t('common:busy.saving')} title={needRole} onClick={() => pick.mutate(k)}>{t('guess.instead', { kind: kindLabel(k) })}</Button>)}
          </span>
        </div>
      ) : null}
    </div>
  )
}

/** The rows a change can be made from, each with its status line. */
const RESULT_ROWS = ['kind', 'vendor', 'model', 'os', 'hostname']

/** The observation the MAC in use comes from, for its source. */
const macObs = (d: DeviceDetail) => d.observations.find((o) => o.field === 'mac' && o.current)

/** The side rail: what the device is, each value with where it came from. The page header already says its type, address and when it
 *  was last seen; the rail says the rest once. Labels sit above their values, so a long OS string never squeezes them. The type and the
 *  OS have an Edit dialog (operators); the maker, model and host name follow the sources, with Use detected where a person's value and
 *  a trusted source differ. The result of a change shows under its field. */
function About({ d }: { d: DeviceDetail }) {
  const { t } = useTranslation('inventory')
  const can = useCan('operator')
  const a = d.asset
  const out = useIdentityOutcome({ id: a.id, name: pageName(d) })
  const [editing, setEditing] = useState<'os' | 'kind' | TextField | null>(null)
  const [suggested, setSuggested] = useState<string | undefined>() // Edit first on a suggestion: the text the OS dialog opens with
  const row = (label: ReactNode, value: ReactNode, id: string, edit?: ReactNode) => (
    <div className="grid gap-1" key={id}>
      <dt className="flex min-h-6 items-center justify-between gap-2 text-caption text-faint">{label}{edit}</dt>
      <dd className="min-w-0 text-sm">{value}{RESULT_ROWS.includes(id) ? <ResultLine out={out} field={id} hidden={editing === id} /> : null}</dd>
    </div>
  )
  // Edit of a field that shows an applied value opens its editor with that value typed in: saving it makes it the person's (INV-67)
  const appliedText = (field: 'os' | 'kind' | TextField) => (field === 'os' ? undefined : d.applied?.[field]?.value)
  const edit = (field: 'os' | 'kind' | TextField, label: string) => (can ? <EditButton field={field} label={label} onClick={() => { setSuggested(appliedText(field)); setEditing(field) }} /> : undefined)
  const osConflict = !!a.os_correction?.disagrees && !!a.os_correction.detected
  const mac = macObs(d)
  return (
    <Card title={t('detail.about')} id="overview">
      <SuggestionCard d={d} out={out} onEdit={(field, text) => { setSuggested(text); setEditing(field) }} />
      <dl className="grid gap-3.5">
        {row(t('detail.kind'), d.applied?.kind ? <AppliedLine d={d} field="kind" v={d.applied.kind} shown={kindLabel(d.applied.kind.value as AssetKind)} out={out} />
          : <KindField d={d} out={out} />, 'kind', edit('kind', t('identity.editKind')))}
        {row(t('detail.maker'), <>{d.applied?.vendor ? <AppliedLine d={d} field="vendor" v={d.applied.vendor} out={out} /> : <Identity v={a.vendor} />}<DetectedNotice d={d} field="vendor" out={out} /></>, 'vendor', edit('vendor', t('identity.editVendor')))}
        {row(t('detail.model'), <>{d.applied?.model ? <AppliedLine d={d} field="model" v={d.applied.model} out={out} /> : <Identity v={a.model} />}<DetectedNotice d={d} field="model" out={out} /></>, 'model', edit('model', t('identity.editModel')))}
        {row(t('detail.os'), <>
          <OsValue d={d} out={out} can={can} />
          {a.os_replaced ? <div className="mt-1"><ReplacedNote assetId={a.id} note={a.os_replaced} field="os" onSet={() => { setSuggested(undefined); setEditing('os') }} /></div> : null}
          {osConflict ? null : <DetectedNotice d={d} field="os" out={out} />}
        </>, 'os', edit('os', t('identity.editOs')))}
        {row(hostnameObs(d)?.source === 'manual' ? t('detail.hostnameManual') : t('detail.hostname'), <><HostName d={d} /><DetectedNotice d={d} field="hostname" out={out} /></>, 'hostname')}
        {row(t('detail.mac'), <>
          {a.mac ? <span className="inline-flex flex-wrap items-center gap-x-2 gap-y-1"><span className="font-mono text-meta">{a.mac}</span>{mac ? <SourceBadge source={mac.source} confidence={mac.confidence} /> : null}<CopyButton value={a.mac} label={t('detail.copyMac')} /></span> : <span className="text-muted">{t('common:unknown')}</span>}
          {a.private_mac ? <div data-testid="private-mac-note" className="mt-1"><InfoLine className="text-caption text-muted" topic={t('privateMac.note')} info={t('privateMac.noteInfo')}>{t('privateMac.note')}</InfoLine></div> : null}
        </>, 'mac')}
        {/* a hand-added device's first_seen is when a person added it, not a sighting; last_seen is one only once a report moved it */}
        {/* first seen (or added by hand) relative while recent, a date after two weeks, the exact time on hover; last seen is the header's */}
        {row(a.origin === 'manual' ? t('detail.addedByHand') : t('detail.firstSeen'), <time dateTime={a.first_seen} title={fmtDateTime(a.first_seen)} className="tabular-nums">{Date.now() - Date.parse(a.first_seen) > 14 * 86_400_000 ? fmtDate(a.first_seen) : fmtRelative(a.first_seen)}</time>, 'first')}
        {row(t('detail.origin'), a.is_box ? t('box.origin') : a.origin === 'manual' ? t('detail.originManual') : t('detail.originDiscovered'), 'origin')}
      </dl>
      {can ? <>
        <OsDialog d={d} out={out} suggested={suggested} open={editing === 'os'} onOpenChange={(v) => { setEditing(v ? 'os' : null); if (!v) setSuggested(undefined) }} />
        <KindDialog d={d} out={out} suggested={suggested} open={editing === 'kind'} onOpenChange={(v) => { setEditing(v ? 'kind' : null); if (!v) setSuggested(undefined) }} />
        {(['vendor', 'model'] as const).map((f) => <IdentityTextDialog key={f} d={d} out={out} field={f} suggested={suggested} open={editing === f} onOpenChange={(v) => { setEditing(v ? f : null); if (!v) setSuggested(undefined) }} />)}
      </> : null}
    </Card>
  )
}

/** The observation the host name in use comes from; its source names the row ("entered by hand" for a person's, else "seen on the network"). */
const hostnameObs = (d: DeviceDetail) => d.observations.find((o) => o.field === 'hostname' && o.current)

/** The host name the network reports (or typed when the device was added), with its source: read-only, apart from the name in
 *  Vedette that the title shows and Rename changes. */
function HostName({ d }: { d: DeviceDetail }) {
  const { t } = useTranslation('inventory')
  const host = d.asset.hostname
  if (!host) return <span className="text-muted">{t('detail.hostnameNone')}</span>
  const obs = hostnameObs(d)
  return (
    <span className="inline-flex flex-wrap items-center gap-x-2 gap-y-1">
      <span className="[overflow-wrap:anywhere]" data-testid="device-hostname">{host}</span>
      {obs ? <SourceBadge source={obs.source} confidence={obs.confidence} /> : null}
    </span>
  )
}

/** Rename the device in Vedette: the pencil next to the page title opens a short dialog over the page (an edit never opens inside the
 *  page). The name wins on every page (nameOf, inventory.DisplayName); empty goes back to the default name. The host name the network
 *  reports is not changed. */
function RenameDevice({ d }: { d: DeviceDetail }) {
  const { t } = useTranslation('inventory')
  const can = useCan('operator')
  const [open, setOpen] = useState(false)
  return (
    <>
      <Button size="icon" variant="ghost" className="ml-1" disabled={!can} aria-label={t('detail.renameDevice')} title={can ? t('detail.renameDevice') : t('common:needRole', { role: t('common:role.operator') })}
        onClick={() => setOpen(true)}><Pencil /></Button>
      <Dialog open={open} onOpenChange={setOpen}>
        {open ? <RenameForm d={d} onClose={() => setOpen(false)} /> : null}
      </Dialog>
    </>
  )
}

function RenameForm({ d, onClose }: { d: DeviceDetail; onClose: () => void }) {
  const { t } = useTranslation('inventory')
  const act = useDeviceAction(d.asset.id)
  const saved = d.asset.name ?? ''
  const [text, setText] = useState(saved)
  const fallback = nameOf({ ...d.asset, applied: d.applied, name: null }, kindLabel(d.asset.kind)) // the default name: what an empty name shows
  const next = text.trim()
  const bad = badUserName(next) // the characters the backend refuses (#929)
  const [refused, setRefused] = useState('') // why the server refused the last save, under the field (#929)
  function submit(e: React.FormEvent) {
    e.preventDefault()
    if (bad || act.patch.isPending) return
    if (next === saved) { onClose(); return }
    act.patch.mutate({ name: next }, {
      onSuccess: () => { toast.success(next ? t('detail.renamed', { name: next }) : t('detail.renameReset', { name: fallback })); onClose() },
      onError: (err) => { setRefused(errorText(err)); requestAnimationFrame(() => document.getElementById('device-name')?.focus()) }, // the field keeps the focus and says why
    })
  }
  return (
    <DialogContent dirty={false} title={t('detail.renameDevice')}>
      <form onSubmit={submit} noValidate className="grid gap-4">
        <Field label={t('detail.renameLabel')} htmlFor="device-name" hint={t('detail.renameHint', { name: fallback })} error={bad ? t('detail.renameBad') : refused || undefined}>
          <Input id="device-name" autoFocus value={text} maxLength={64} placeholder={fallback} aria-invalid={bad || !!refused || undefined}
            aria-describedby={bad || refused ? 'device-name-error' : 'device-name-hint'} onChange={(e) => { setText(e.target.value); setRefused('') }} />
        </Field>
        <DialogFooter>
          <Button type="button" onClick={onClose}>{t('common:cancel')}</Button>
          <Button type="submit" variant="primary" disabled={bad} busy={act.patch.isPending} busyLabel={t('common:busy.saving')}>{t('detail.renameSave')}</Button>
        </DialogFooter>
      </form>
    </DialogContent>
  )
}

const Observations = memo(function Observations({ list, info }: { list: Observation[]; info?: ReactNode }) {
  const { t } = useTranslation('inventory')
  const columns: ColumnDef<Observation>[] = [
    { id: 'field', header: t('obs.field'), accessorFn: (o) => t(`obs.fields.${o.field}`), cell: ({ getValue }) => <span className="whitespace-nowrap font-medium">{getValue() as string}</span> },
    { id: 'value', header: t('obs.value'), accessorFn: (o) => (o.field === 'kind' ? kindLabel(o.value) : o.value) },
    { id: 'source', header: t('obs.source'), accessorFn: (o) => o.confidence, cell: ({ row }) => <SourceBadge source={row.original.source} confidence={row.original.confidence} basis={row.original.basis} /> },
    { id: 'at', header: t('obs.at'), accessorFn: (o) => new Date(o.seen_at).getTime(), cell: ({ row }) => <time dateTime={row.original.seen_at} className="whitespace-nowrap text-meta text-muted">{fmtDateTime(row.original.seen_at)}</time> },
    { id: 'current', header: t('obs.state'), enableSorting: false, accessorFn: (o) => Number(o.current), cell: ({ row }) => (row.original.current ? <Chip tone="ok">{t('obs.current')}</Chip> : <span className="text-meta text-muted">{t(row.original.contradicts_type ? 'obs.notUsedType' : 'obs.kept')}</span>) },
  ]
  return (
    <DataTable urlKey="observations" caption={t('obs.caption')} data={list} columns={columns} pageSize={100}
      summary={list.length ? <>{t('obs.summary', { count: list.length })}{info ? <InfoTip topic={t('obs.title')}>{info}</InfoTip> : null}</> : null}
      mobileRow={(o) => (
        <div className="grid gap-1">
          <div className="flex items-start justify-between gap-3">
            <span className="min-w-0 text-sm [overflow-wrap:anywhere]"><span className="font-medium">{t(`obs.fields.${o.field}`)}:</span> {o.field === 'kind' ? kindLabel(o.value) : o.value}</span>
            {o.current ? <Chip tone="ok">{t('obs.current')}</Chip> : null}
          </div>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-caption text-muted">
            <SourceBadge source={o.source} confidence={o.confidence} basis={o.basis} />
            <time dateTime={o.seen_at}>{fmtDateTime(o.seen_at)}</time>
            {o.current ? null : <span>{t(o.contradicts_type ? 'obs.notUsedType' : 'obs.kept')}</span>}
          </div>
        </div>
      )} />
  )
})

/** Who lists a device's open ports, for the empty state: the box lists its own, an agent lists its machine's, the active
 *  sensor scans the rest. */
type PortsBy = 'box' | 'boxContainer' | 'agent' | 'fragile' | 'scan'

const Services = memo(function Services({ list, by, asset, info }: { list: Service[]; by: PortsBy; asset: DeviceDetail['asset']; info?: ReactNode }) {
  const { t } = useTranslation(['inventory', 'findings', 'scanning'])
  const scanning = useScanning().data
  // On the box its own ports (source agent, host INV-9b) are read by the box itself, as its software is: "This box", not "Agent".
  const source = (sv: Service) => (by === 'box' && sv.source === 'agent' ? <span className="text-caption text-muted">{t('box.source')}</span> : <SourceBadge source={sv.source} confidence={sv.confidence} />)
  // No port yet: the empty state stands under the list's search, as on every list
  const [body, why] = {
    box: [t('services.emptyBox'), t('services.emptyBoxInfo')],
    boxContainer: [t('services.emptyBoxContainer'), t('services.emptyBoxContainerInfo')],
    agent: [t('services.emptyAgent'), t('services.emptyAgentInfo')],
    fragile: [t('services.emptyFragile'), t('services.emptyFragileInfo')],
    // "Check this device now" is named only when this page shows it (the button's rule, scanning/canScan.ts); otherwise why not
    scan: [t('services.emptyBody'), ((r) => r ? t(`scanning:selection.device.${r}`) : t('services.emptyBodyInfo'))(scanRefusal(factsOf(asset), scanning))],
  }[by]
  const empty = <EmptyState title={t('services.empty')} info={why}>{body}</EmptyState>
  // A device with several addresses (a merge, two cards) lists one port open on two of them twice: the address column tells them apart.
  const where = list.some((sv) => sv.address) ? (sv: Service) => sv.address ?? asset.ip : null
  const columns: ColumnDef<Service>[] = [
    { id: 'port', header: t('services.port'), accessorFn: (s) => s.port, cell: ({ row }) => <span className="whitespace-nowrap">{row.original.port}/{row.original.proto}</span> },
    ...(where ? [{ id: 'address', header: t('services.address'), accessorFn: where, cell: ({ row }) => <span className="tabular-nums">{where(row.original)}</span> } satisfies ColumnDef<Service>] : []),
    { id: 'name', header: t('services.name'), accessorFn: (s) => s.name },
    { id: 'product', header: t('services.product'), accessorFn: (s) => s.product ?? '', cell: ({ getValue }) => (getValue() as string) || <span className="text-muted">–</span> },
    { id: 'version', header: t('services.version'), accessorFn: (s) => s.version ?? '', cell: ({ getValue }) => (getValue() as string) || <span className="text-muted">–</span> },
    { id: 'detail', header: t('services.detail'), accessorFn: (s) => s.detail ?? '', cell: ({ getValue }) => <span className="text-meta [overflow-wrap:anywhere]">{(getValue() as string) || <span className="text-muted">–</span>}</span> },
    { id: 'source', header: t('obs.source'), accessorFn: (s) => s.confidence, cell: ({ row }) => source(row.original) },
  ]
  return (
    <DataTable urlKey="services" caption={t('services.caption')} data={list} columns={columns} empty={empty}
      summary={<>{t('services.summary', { count: list.length })}{info ? <InfoTip topic={t('services.title')}>{info}</InfoTip> : null}</>}
      mobileRow={(sv) => (
        <div className="grid gap-1">
          <span className="text-sm font-medium">{sv.port}/{sv.proto} {sv.name}{where ? <span className="ml-2 font-normal tabular-nums text-muted">{where(sv)}</span> : null}</span>
          {sv.product || sv.version ? <span className="text-meta [overflow-wrap:anywhere]">{[sv.product, sv.version].filter(Boolean).join(' ')}</span> : null}
          {sv.detail ? <span className="text-meta text-muted [overflow-wrap:anywhere]">{sv.detail}</span> : null}
          <span className="text-caption text-muted">{source(sv)}</span>
        </div>
      )} />
  )
})

const VERSION_RE = /^[A-Za-z0-9_.\-+() ]{1,40}$/ // the backend's versionRE: what "edit version" accepts

/** "Also seen by: 10.2 (Active scan, 2 hours ago)": the other sources of the software, quiet evidence under its value. */
function AlsoSeenLine({ also }: { also: AlsoSeen[] }) {
  const { t } = useTranslation('inventory')
  if (!also.length) return null
  const reads = also.map((o) => t('software.alsoSeenItem', { version: o.version || t('software.noVersion'), source: t(`common:source.${o.source}`), when: fmtRelative(o.seen_at) }))
  return <span className="text-caption text-muted [overflow-wrap:anywhere]" data-testid="software-also-seen">{t('software.alsoSeen', { reads: reads.join('; ') })}</span>
}

// The tables' cells are drawn by functions made on each render, so a table drawn again mounts its cells again (an open row menu
// closes). The page's header and tab counts change as the findings answer arrives: the tables are drawn again only when their device does.
/** A person's answer about the system the line runs on (a platform question's, INV-60): what they said, who and when; set aside (the
 *  line's evidence moved, so Vedette asks again) in the warning tone with the evidence it moved to. Clear is in the line's menu. */
function PlatformNote({ sw }: { sw: SoftwareLine }) {
  const { t } = useTranslation('inventory')
  const p = sw.platform
  if (!p || sw.not_installed) return null
  const said = p.is ? t('software.platformIs', { system: p.is }) : t('software.platformNot', { systems: (p.not_on ?? []).join(', ') })
  const who = p.by ? t('software.platformBy', { user: p.by, when: fmtDate(p.at) }) : t('software.platformAt', { when: fmtDate(p.at) })
  return (
    <span className="grid gap-0.5 text-caption" data-testid="software-platform">
      <span className="[overflow-wrap:anywhere]">{said}</span>
      <span className="text-muted">{who}</span>
      {p.aside ? <span className="text-warn [overflow-wrap:anywhere]" data-testid="software-platform-aside">{t('software.platformAside', { evidence: p.aside })}</span> : null}
    </span>
  )
}

const SoftwareList = memo(function SoftwareList({ d, info, listActions }: { d: DeviceDetail; info?: ReactNode; listActions?: ReactNode }) {
  const { t } = useTranslation(['inventory', 'findings', 'scanning'])
  const can = useCan('operator')
  const act = useDeviceAction(d.asset.id)
  const words = useOutcomeWords()
  const here = { id: d.asset.id, name: pageName(d) }
  const [editing, setEditing] = useState<SoftwareLine | null>(null)
  const [gone, setGone] = useState<SoftwareLine | null>(null)
  // "Ask the agent now" (agent-intake INV-23) for the agent's rows: only while an osquery agent reads the device and a new ask is possible
  const agentOn = useModuleEnabled('agent-intake')
  const report = useAgentReport(d.asset.id, agentOn === true && !d.asset.is_box && d.asset.software.some((sw) => sw.source === 'agent'))
  const ask = useAskReport(d.asset.id)
  const r = report.data
  // an outdated Vedette reporter cannot be asked (409 reporter_outdated): the item stays, disabled, with the reason
  const outdated = r?.agent === 'osquery' && r.outdated
  const canAsk = r?.agent === 'osquery' && !r.outdated && !r.asked_at && !(r.ask_again_at && Date.parse(r.ask_again_at) > Date.now())
  // One row per software line, as the server built it: its value, the other readings under it, a person's entry or "not installed".
  const list = d.asset.software
  // What each software line needs, from the device's By device card and Needs your input, by the line's id (a reading names its line).
  const lineIdOf = new Map(list.flatMap((l) => [[l.id, l.id] as const, ...l.also_seen.map((o) => [o.id, l.id] as const)]))
  const needs = needsByLine(useSoftwareNeeds(d.asset.id), lineIdOf)
  // The OS the device uses has a line of its own when no row shows it (an OS from the agent, SNMP or the device's LLDP statement);
  // a network scan's OS guess, or the OS row a person declared, is its own row, never also a line. The box's own OS is its package list.
  const os = d.asset.os
  const osBox = os && os.basis !== 'guess' && !os.software_id && !d.asset.is_box && !list.some((sw) => sw.display === os.value) ? (
    <div className="mb-3 grid gap-1 rounded-md border border-rule bg-surface px-4 py-3 text-sm" data-testid="software-os">
      <span className="font-medium">{t('software.os')}</span>
      <span className="flex flex-wrap items-center gap-x-2 gap-y-1"><span className="[overflow-wrap:anywhere]">{os.value}</span><SourceBadge source={os.source} confidence={os.confidence} basis={os.basis} /></span>
      <SoftwareNeeds assetId={d.asset.id} softwareId={`os:${d.asset.id}`} needs={needs} />
    </div>
  ) : null

  const needRole = can ? undefined : t('common:needRole', { role: t('common:role.operator') })
  const version = (sw: SoftwareLine) => {
    const c = sw.correction
    if (sw.not_installed && c) {
      const date = fmtDate(c.set_at)
      const now = c.detected ? [c.detected.display, c.detected.version].filter(Boolean).join(' ') : ''
      return (
        <div className="grid gap-1">
          <span className="text-muted line-through">{sw.version || t('software.noVersion')}</span>
          {c.active ? <span className="text-caption font-medium">{t('software.notInstalled', { date })}</span>
            : <span className="text-caption text-warn">{c.detected ? t('software.notInstalledStale', { date, now, source: t(`common:source.${c.detected.source}`) }) : t('software.notInstalledGone', { date })}</span>}
        </div>
      )
    }
    // INV-50: the one notice, only when another source reads another release (`differs`); the same release is quiet evidence below
    const differing = sw.differs ? sw.also_seen.find((o) => !o.same_release && o.source !== 'manual') : undefined
    const v = differing?.version ?? ''
    // a package a source read from the device's package database is matched on its full package release: that is the version shown,
    // the upstream version under it (a person's own entry says its release in EnteredNote)
    const pkg = sw.source !== 'manual' ? sw.pkg_version : null
    return (
      <div className="grid gap-1">
        {pkg ? (
          <span className="grid gap-0.5" data-testid="software-package-release">
            <span className="[overflow-wrap:anywhere]">{pkg}</span>
            {sw.version && sw.version !== pkg ? <span className="text-caption text-muted">{t('software.upstreamVersion', { version: sw.version })}</span> : null}
          </span>
        ) : <span>{sw.version || <span className="text-muted">{t(sw.basis === 'guess' ? 'software.guessNoVersion' : 'software.noVersion')}</span>}</span>}
        {sw.replaced ? <ReplacedNote assetId={d.asset.id} note={sw.replaced} field="version" onSet={() => setEditing(sw)} /> : null}
        <EnteredNote assetId={d.asset.id} sw={sw} />
        {differing ? (
          <span className="flex flex-wrap items-center gap-x-2 gap-y-1 text-caption text-warn" data-testid="software-differs">
            {t('software.differs', { version: v || t('software.noVersion'), source: t(`common:source.${differing.source}`), when: fmtRelative(differing.seen_at) })}
            {sw.source === 'manual' && VERSION_RE.test(v) ? (
              <Button size="sm" variant="secondary" disabled={!can || act.setVersion.isPending} busy={act.setVersion.isPending && act.setVersion.variables?.sid === sw.id} busyLabel={t('common:busy.saving')} title={needRole} aria-label={t('software.acceptLabel', { version: v, name: sw.display })}
                onClick={() => takeVersion(sw, v)}>
                {t('software.accept', { version: v })}
              </Button>
            ) : null}
          </span>
        ) : null}
        <AlsoSeenLine also={sw.also_seen} />
        <PlatformNote sw={sw} />
      </div>
    )
  }
  // "Use <version>": the version a differing source reads becomes the person's entry. A version the device itself states otherwise is
  // said back once (409 contradicts_device) with "Save anyway", as in the version dialog.
  const takeVersion = (sw: SoftwareLine, v: string, confirm = false) => act.setVersion.mutate({ sid: sw.id, version: v, ...(confirm ? { confirm: true } : {}) }, {
    onSuccess: (r) => words.toast(r.outcome, { said: t('software.edited', { name: sw.display, version: v }), device: here, here: true }),
    onError: (e) => {
      if (e instanceof ApiError && e.code === 'contradicts_device') toast.warning(e.message, { action: { label: t('software.saveAnyway'), onClick: () => takeVersion(sw, v, true) } })
      else toast.error(errorText(e))
    },
  })
  // The row's actions in one "More" menu. Every line can be corrected (INV-41): the version a person gives stands until a source
  // reports a newer one. A person's correction can be changed or undone; software a person declared is changed or removed; a reported
  // line can also be marked not installed, and an agent's line can ask the agent to report now. "Not installed" keeps its Clear button.
  // `can_correct` false (the box refuses a correction of that line) hides "Correct version…"; absent, it is offered.
  const remove = (sw: SoftwareLine, done: string) => act.removeSoftware.mutate(sw.id, {
    onSuccess: (r) => words.toast(r?.outcome, { said: t(done, { name: sw.display }), device: here, here: true }), onError: (e) => toast.error(errorText(e)) })
  // A person's answer about the line's system (a platform question's) is cleared ({}): Vedette asks again, and the toast says what came of it
  const clearPlatform = (sw: SoftwareLine) => act.platform.mutate({ sid: sw.id, platform: {} }, {
    onSuccess: (r) => words.toast(r.outcome, { said: t('software.platformCleared', { name: sw.display }), device: here, here: true }), onError: (e) => toast.error(errorText(e)) })
  const platformItem = (sw: SoftwareLine) => (sw.platform ? (
    // busy-guard: the line's More button shows the wait (busy) while the answer is cleared
    <DropdownMenuItem onSelect={() => clearPlatform(sw)}><Undo2 />{t('software.platformClear')}</DropdownMenuItem>
  ) : null)
  const actions = (sw: SoftwareLine) => {
    if (sw.not_installed) {
      return (
        <Button size="sm" variant="secondary" disabled={!can || act.removeSoftware.isPending} busy={act.removeSoftware.isPending && act.removeSoftware.variables === sw.id} busyLabel={t('common:busy.saving')}
          title={needRole} aria-label={t('software.clearLabel', { name: sw.display })}
          onClick={() => remove(sw, 'software.cleared')}>{t('software.clear')}</Button>
      )
    }
    const manual = sw.source === 'manual'
    // The box's own packages can be corrected like any line; they are never marked not installed (the box reads its package database)
    const notInstalled = !manual && !d.asset.is_box
    if (!manual && sw.can_correct === false && !notInstalled && !sw.platform) return null
    return (
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button size="sm" variant="ghost" disabled={!can} title={needRole ?? t('software.menu', { name: sw.display })} aria-label={t('software.menu', { name: sw.display })}
            busy={(act.removeSoftware.isPending && act.removeSoftware.variables === sw.id) || (act.platform.isPending && act.platform.variables?.sid === sw.id) || (sw.source === 'agent' && ask.isPending)}><MoreHorizontal /></Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end">
          {manual && sw.correction ? (
            <>
              <DropdownMenuItem onSelect={() => setEditing(sw)}><Pencil />{t('software.correctAction')}</DropdownMenuItem>
              {/* busy-guard: the line's More button shows the wait (busy) while the correction is undone */}
              <DropdownMenuItem onSelect={() => remove(sw, 'software.correctionUndone')}><Undo2 />{t('software.undoCorrection')}</DropdownMenuItem>
              {platformItem(sw)}
            </>
          ) : manual ? (
            <>
              <DropdownMenuItem onSelect={() => setEditing(sw)}><Pencil />{t('software.editAction')}</DropdownMenuItem>
              {/* busy-guard: the line's More button shows the wait (busy) while the software is removed */}
              <DropdownMenuItem onSelect={() => remove(sw, 'software.removed')}><Trash2 />{t('software.removeAction')}</DropdownMenuItem>
              {platformItem(sw)}
            </>
          ) : (
            <>
              {sw.can_correct !== false ? <DropdownMenuItem onSelect={() => setEditing(sw)}><Pencil />{t('software.correctAction')}</DropdownMenuItem> : null}
              {/* busy-guard: the agent line's More button shows the wait (busy) while the agent is asked */}
              {sw.source === 'agent' && canAsk ? <DropdownMenuItem onSelect={() => ask.mutate(undefined, { onSuccess: () => toast.success(t('software.askedAgent')), onError: (e) => toast.error(askErrorText(e)) })}><RefreshCw />{t('software.askAgent')}</DropdownMenuItem> : null}
              {sw.source === 'agent' && outdated ? (
                <DropdownMenuItem disabled className="items-start" title={outdatedText()}>
                  <RefreshCw /><span className="grid"><span>{t('software.askAgent')}</span><span className="text-caption text-muted">{t('common:agentProgram.askOff')}</span></span>
                </DropdownMenuItem>
              ) : null}
              {notInstalled ? <DropdownMenuItem onSelect={() => setGone(sw)}><EyeOff />{t('software.notInstalledAction')}</DropdownMenuItem> : null}
              {platformItem(sw)}
            </>
          )}
        </DropdownMenuContent>
      </DropdownMenu>
    )
  }
  const columns: ColumnDef<SoftwareLine>[] = [
    { id: 'name', header: t('software.name'), accessorFn: (s) => s.display, cell: ({ row }) => {
      const raw = rawProductLine(row.original.display, row.original.vendor, row.original.product)
      return <div className="grid"><span className="font-medium">{row.original.display}</span>{raw ? <span className="text-caption text-muted">{raw}</span> : null}</div>
    } },
    { id: 'version', header: t('software.version'), accessorFn: (s) => s.version ?? '', cell: ({ row }) => version(row.original) },
    { id: 'kev', header: t('findings:needs.column'), accessorFn: (sw) => needsRank(needs, sw.id), sortDescFirst: true, cell: ({ row }) => <SoftwareNeeds assetId={d.asset.id} softwareId={row.original.id} needs={needs} /> },
    { id: 'source', header: t('obs.source'), accessorFn: (s) => s.confidence, cell: ({ row }) => (d.asset.is_box ? <span className="text-caption text-muted">{t('box.source')}</span> : <SourceBadge source={row.original.source} confidence={row.original.confidence} basis={row.original.basis} />) },
    { id: 'actions', header: () => <span className="sr-only">{t('software.actions')}</span>, enableSorting: false, cell: ({ row }) => actions(row.original) },
  ]
  return (
    <>
      {osBox ?? (list.length ? <OsNeeds assetId={d.asset.id} needs={needs} /> : null)}
      <DataTable urlKey="software" caption={t('software.caption')} data={list} columns={columns} actions={listActions}
        empty={<EmptyState title={t('software.empty')} info={t('software.emptyBodyInfo')}>{t('software.emptyBody')}</EmptyState>}
        summary={list.length ? <>{t('software.summary', { count: list.length })}{info ? <InfoTip topic={t('software.title')}>{info}</InfoTip> : null}</> : null}
        mobileRow={(sw) => (
          <div className="flex items-start justify-between gap-3">
            <div className="grid min-w-0 gap-1">
              <span className="text-sm font-medium [overflow-wrap:anywhere]">{sw.display}</span>
              {rawProductLine(sw.display, sw.vendor, sw.product) ? <span className="text-caption text-muted">{rawProductLine(sw.display, sw.vendor, sw.product)}</span> : null}
              <div className="text-meta">{version(sw)}</div>
              <SoftwareNeeds assetId={d.asset.id} softwareId={sw.id} needs={needs} />
              <span className="text-caption text-muted">{d.asset.is_box ? t('box.source') : <SourceBadge source={sw.source} confidence={sw.confidence} basis={sw.basis} />}</span>
            </div>
            {actions(sw)}
          </div>
        )} />
      <VersionDialog key={editing?.id ?? ''} sw={editing} assetId={d.asset.id} deviceName={pageName(d)} onClose={() => setEditing(null)} />
      <NotInstalledDialog sw={gone} assetId={d.asset.id} device={pageName(d)} onClose={() => setGone(null)} />
    </>
  )
})

function Notes({ d }: { d: DeviceDetail }) {
  const { t } = useTranslation('inventory')
  const can = useCan('operator')
  const act = useDeviceAction(d.asset.id)
  const saved = d.asset.notes ?? ''
  const [text, setText] = useState(saved)
  // the Save button shows only once the text differs from what is saved: an unchanged note has nothing to save
  return (
    <Card title={<Label htmlFor="device-notes" className="text-base font-semibold">{t('notes.title')}</Label>} id="notes">
      <div className="grid gap-2">
        <Textarea id="device-notes" aria-label={t('notes.label')} value={text} maxLength={2000} rows={3} disabled={!can} title={can ? undefined : t('common:needRole', { role: t('common:role.operator') })} placeholder={t('notes.placeholder')} onChange={(e) => setText(e.target.value)} />
        {text !== saved ? (
          <div className="flex gap-2">
            <Button size="sm" variant="primary" disabled={!can || act.patch.isPending} busy={act.patch.isPending && act.patch.variables?.notes !== undefined} busyLabel={t('common:busy.saving')} onClick={() => act.patch.mutate({ notes: text }, { onSuccess: () => toast.success(t('notes.saved')), onError: (e) => toast.error(errorText(e)) })}>{t('notes.save')}</Button>
            <Button size="sm" variant="ghost" disabled={act.patch.isPending} onClick={() => setText(saved)}>{t('common:cancel')}</Button>
          </div>
        ) : null}
      </div>
    </Card>
  )
}

function Approval({ d }: { d: DeviceDetail }) {
  const { t } = useTranslation('inventory')
  const can = useCan('operator')
  const act = useDeviceAction(d.asset.id)
  const navigate = useNavigate()
  const [del, setDel] = useState(false)
  const [ign, setIgn] = useState(false)
  const name = pageName(d)
  const words = useOutcomeWords()
  const fail = (e: unknown) => toast.error(errorText(e))
  return (
    <Notice tone="warn" title={d.suspicious ? t('approval.suspicious') : d.asset.state === 'seen' ? t('approval.quiet') : t('approval.pending')} info={t('approval.bodyInfo')} actions={<>
        <Button variant="primary" disabled={!can} busy={act.approve.isPending} busyLabel={t('inventory:pending.adding')} onClick={() => act.approve.mutate(undefined, { onSuccess: () => toast.success(t('pending.approved', { name }), { description: t('pending.findLater') }), onError: fail })}>{t('pending.approve')}</Button>
        <Button disabled={!can} busy={act.ignore.isPending} busyLabel={t('common:busy.saving')} onClick={() => setIgn(true)}>{t('pending.ignore')}</Button>
        <Button variant="ghost" disabled={!can} onClick={() => setDel(true)}><Trash2 />{t('pending.delete')}</Button>
      </>}>
      {d.asset.state === 'seen' ? t('approval.quietBody') : t('approval.body')}
      <IgnoreDialog open={ign} onOpenChange={setIgn} name={name} mac={d.asset.mac} findings={d.findings_count} pending={act.ignore.isPending} error={act.ignore}
        onConfirm={() => act.ignore.mutate(true, { onSuccess: (r) => { setIgn(false); words.toast(r.outcome, { said: t('pending.ignored', { name }), device: { id: d.asset.id, name }, here: true }, { description: t('pending.ignoredLater') }) } })} />
      <DeleteDialog open={del} onOpenChange={setDel} name={name} findings={d.findings_count} pending={act.remove.isPending} agent={d.agent} noMac={!d.asset.mac} seenAt={seenAtOf(d.asset)} onIgnore={() => { setDel(false); setIgn(true) }} error={act.remove}
        onConfirm={(agent) => act.remove.mutate(agent, { onSuccess: () => { toast.success(t('delete.done', { name })); void navigate('/devices') } })} />
    </Notice>
  )
}

/** The device's findings, first on its page: the same fix rows and CVE rows as Findings › Open by device (a CVE row opens the finding's
 *  drawer here, `?finding=`), then the CVEs Vedette cannot decide for it and the way to what was handled. */
function FindingsTab({ id, summary, review, undecided, onOpen, activeId, check, card }: { id: string; summary: DeviceFindingsSummary | undefined; review: number; undecided: number; onOpen: (f: string) => void; activeId: string; check: DeviceCheckValue; card: React.ReactNode }) {
  const { t } = useTranslation(['inventory', 'findings'])
  const [params, setParams] = useSearchParams()
  const q = params.get(FINDINGS_Q) ?? ''
  // as Findings › Open: the list opens on the most urgent status that has findings (All is the last chip); a search shows them all
  const counts = summary?.counts
  const auto = q ? 'all' : counts ? (OPEN_FINDING_STATUSES.find((x) => counts[x] > 0) ?? 'all') : undefined
  const status = params.get('status') ?? auto ?? ''
  const handled = useHandledList({ device: id }, ONE, !!summary).data?.total ?? 0
  const set = (patch: Partial<OpenState>) => setParams((prev) => {
    const p = new URLSearchParams(prev)
    if (patch.q !== undefined) { if (patch.q) p.set(FINDINGS_Q, patch.q); else p.delete(FINDINGS_Q) }
    if (patch.status !== undefined) { if (patch.status) p.set('status', patch.status); else p.delete('status') }
    return p
  }, { replace: true, preventScrollReset: true })
  const none = summary && summary.open === 0 && !q && (!status || status === 'all')
  // "No open findings" only from a device that was checked: one still checking, waiting for the data or that cannot be checked says so
  const unchecked = !!check && check.state !== 'checked'
  // what the Needs review tab lists: what a person can settle, else what nothing has decided yet
  const reviewLink = review || undecided ? <TextLink to={tabSearch(params, 'possible')}>{review ? t('findings:device.reviewNote', { count: review }) : t('findings:device.undecidedNote', { count: undecided })}</TextLink> : null
  return (
    <section id="device-findings" aria-label={t('findings:device.title')} className="grid gap-6">
      {/* where its check stands when that needs a word or a step: nothing of it can be matched yet (with what to do), hidden, late.
          Here, where its findings would be, never a banner over the whole page */}
      {card}
      {/* nothing open: a device not checked says where its check stands (with the CVEs to review under it), never "No open findings";
          a checked one gets the full empty state only when nothing waits below either (the CVEs maybe affected carry the tab then) */}
      {none && unchecked ? <div className="grid gap-3"><NoFindings check={check} fallback={null} />{reviewLink ? <p className="text-sm">{reviewLink}</p> : null}</div>
        : none && reviewLink ? <p className="flex flex-wrap items-center gap-x-2 gap-y-1 text-sm text-muted"><ShieldCheck aria-hidden className="size-4 text-faint" />{t('findings:device.none')}
          {reviewLink}</p>
        : none ? <EmptyState icon={ShieldCheck} title={t('findings:device.none')}>{t('detail.noFindingsBody')}</EmptyState>
        : <OpenList own pending={!params.get('status') && auto === undefined} state={{ group: 'device', status, q, device: id }} set={set} activeId={activeId} onOpen={onOpen} />}
      {/* nothing open: the one AI check of a line whose first match found no CVE says where it stands */}
      {none ? <FirstMatchNote device={id} /> : null}
      {handled ? <p className="text-meta"><TextLink to={`/findings?tab=closed&show=handled&device=${encodeURIComponent(id)}`}>{t('findings:device.handled', { count: handled })}</TextLink></p> : null}
    </section>
  )
}

/** The fix that comes first on this device, and the finding of its cause (the drawer opens on it). `rest`: when its release does not
 *  clear every one of its findings, the By-fix card's own sentence ("This update clears 12 of 13. Not fixed by it: …"), so the header
 *  never says it clears a CVE it leaves to another fix. */
function useFirstFix(id: string, on: boolean) {
  const title = useFixTitle()
  const words = useStepWords()
  const card = useDeviceCards({ device: id }, ONE, on).data?.items.find((c) => c.device.id === id)
  const block = card?.blocks[0]
  if (!block) return null
  const cause = block.findings.find((f) => f.cve === block.cause) ?? block.findings[0]
  const { cleared, total } = clearsOf(block.findings.length, block.rest)
  const rest = cleared < total ? words.line(block.fix, block.rest, total) : ''
  // without the card's sentence (no rest listed), the count is still only what the release clears
  return cause ? { title: title(block.fix, null), finding: cause.id, count: cleared, rest } : null
}

function Body() {
  const { t } = useTranslation(['inventory', 'findings', 'scanning'])
  const { id = '' } = useParams()
  const q = useDevice(id)
  const can = useCan('operator')
  const navigate = useNavigate()
  const [params, setParams] = useSearchParams()
  const act = useDeviceAction(id)
  const words = useOutcomeWords()
  const [adding, setAdding] = useState(false)
  const [addWith, setAddWith] = useState<AddWith | undefined>() // the check card's add action: the search, the version read, the words
  const [del, setDel] = useState(false)
  const [ign, setIgn] = useState(false)
  const [merging, setMerging] = useState(false)
  const admin = useCan('admin')
  const findingsOn = useModuleEnabled('findings') === true
  const summary = useDeviceFindingsSummary(id)
  // what of the Needs review tab needs a person (the same query the summary reads): its badge and the Findings tab's note say this number
  const possibleCounts = usePossibleCounts(id, findingsOn).data
  const review = possibleCounts ? needsPerson(possibleCounts) : 0
  const undecided = possibleCounts ? Object.values(possibleCounts.groups).reduce((a, b) => a + b, 0) - review : 0
  // the lines the box says wait for their version, the most exploited first: the check card names one of them
  const waitingLines = useMemo(() => (possibleCounts?.version_waiting ?? []).flatMap((w) => (w.software ? [w.software.id] : [])), [possibleCounts])
  const first = useFirstFix(id, findingsOn)
  const qc = useQueryClient()
  const listRow = qc.getQueryData<DevicesResponse>(['inventory', 'devices'])?.items.find((x) => x.id === id)
  const finding = params.get('finding') ?? ''
  const openFinding = (f: string | null) => setParams((prev) => { const p = new URLSearchParams(prev); if (f) p.set('finding', f); else p.delete('finding'); return p }, { preventScrollReset: true })
  // UI.md §3: breadcrumbs (parents only) above the title; also while the device loads or is missing, so the way back is always there.
  const crumbs = [{ label: t('common:shell.devices'), to: '/devices' }]
  const back = <Breadcrumbs items={crumbs} />
  // The page used to open on an Overview tab; its findings lead now and its facts sit in the side rail. An old link lands where its
  // part went: #sources and the fragile line on Sources and checks, #addresses on Observations, anything else on the first tab.
  const { hash, search } = useLocation()
  usePossibleCheckWatch() // a check of this device's possible findings runs in the background: its end is said here, whatever the tab
  useCheckEnded(q.data?.check ?? null) // the device's match ended: its findings and Home are read again
  useEffect(() => {
    // the rows that need review used to sit at the bottom of Findings (#possible): they have their own tab now
    if (params.get('tab') === 'findings' && hash === '#possible') { void navigate({ search: tabSearch(params, 'possible'), hash: '' }, { replace: true }); return }
    if (params.get('tab') !== 'overview') return
    const to = OVERVIEW_PART[hash.slice(1)]
    setParams((prev) => { const p = new URLSearchParams(prev); if (to) p.set('tab', to); else p.delete('tab'); return p }, { replace: true })
  }, [params, setParams, hash, navigate])
  // The device was joined into another one (a link sent earlier, or the box found its other network card while this page was open):
  // the page opens the device it is now, on the same tab (inventory INV-76).
  const goneTo = q.error instanceof ApiError && q.error.status === 404 && typeof q.error.details.merged_into === 'string' ? q.error.details.merged_into : ''
  useEffect(() => {
    if (!goneTo) return
    toast.info(t('detail.joined'), { id: `joined-${goneTo}` })
    void navigate({ pathname: `/devices/${encodeURIComponent(goneTo)}`, search, hash }, { replace: true })
    // the old id may be a device again (Split off gives it back): its next visit asks the box, never this answer
    return () => qc.removeQueries({ queryKey: ['inventory', 'device', id] })
  }, [goneTo, search, hash, navigate, t, qc, id])

  if (goneTo) return <>{back}<Loading /></>
  if (q.isPending) {
    // the device list (cached when the person came from it) already names the device: its header shows at once, the body waits
    const row = listRow
    if (!row) return <>{back}<Loading /></>
    const rk = shownKind(row)
    return (
      <>
        <PageHeader breadcrumbs={crumbs} title={<span className="[overflow-wrap:anywhere]">{nameOf(row, kindLabel(row.kind))}</span>}
          lead={row.risk ? <RiskMarker id={row.id} risk={row.risk} check={row.check} /> : undefined}
          summary={<span className="flex flex-wrap items-center gap-x-2"><span>{rk.applied ? t('applied.kindHeader', { kind: kindLabel(rk.kind) }) : rk.guessed ? t('guess.likelyKind', { kind: kindLabel(rk.kind) }) : kindLabel(rk.kind)}</span>{row.ip && row.ip !== '—' ? <><span aria-hidden className="text-faint">·</span><span className="font-mono text-meta">{row.ip}</span></> : null}</span>} />
        <Loading />
      </>
    )
  }
  if (q.error) {
    if (q.error instanceof ApiError && q.error.status === 404) return <>{back}<EmptyState title={t('detail.notFound')} action={<TextLink to="/devices">{t('detail.backToList')}</TextLink>}>{q.error.message}</EmptyState></>
    return <>{back}<ErrorState error={q.error} onRetry={() => void q.refetch()} /></>
  }
  const d = q.data
  const a = d.asset
  const name = pageName(d)
  const nameApplied = namedByApplied({ ...a, applied: d.applied }) // the name rests on a value a source applied: "not confirmed" after it
  // the type the Devices list shows: the kind, or while it is unknown the type the rules guess, marked likely (one type everywhere)
  const shown = shownKind({ ...a, applied: d.applied })
  const headerKind = shown.applied ? t('applied.kindHeader', { kind: kindLabel(shown.kind) }) : shown.guessed ? t('guess.likelyKind', { kind: kindLabel(shown.kind) }) : kindLabel(shown.kind)
  const tabCount = (n: number, label: string) => ({ count: n, label, tone: 'off' as const })
  const needRole = can ? undefined : t('common:needRole', { role: t('common:role.operator') })
  const badge = pageBadge(summary?.badge, d.risk, d.check)
  // the box's check (findings DeviceCheck): one reason for the list, this page and Home (a version no data names is not_matched)
  const check = d.check
  // after a merge from this page: when another device was kept, this one is gone, so the page moves to the one kept
  const onMerged = (kept: string) => { if (kept !== a.id) void navigate(`/devices/${encodeURIComponent(kept)}`, { replace: true }) }
  const ip = a.ip && a.ip !== '—' ? a.ip : null
  const seen = neverSeen(a) ? t('detail.summaryNeverSeen', { when: fmtRelative(a.first_seen) }) : t('detail.summarySeen', { when: fmtRelative(a.last_seen) })
  // Ignore, Merge and Remove: a waiting device has them in its notice, every other device in the header's menu; the box has none
  // (Vedette runs on it), so no menu that offers only a refusal
  const menu = (a.approved || a.ignored_at) && !a.is_box ? (
    <DropdownMenu>
      <DropdownMenuTrigger asChild><Button size="icon" aria-label={t('detail.more')} title={t('detail.more')}><MoreHorizontal /></Button></DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        <DropdownMenuItem disabled={!admin} title={admin ? undefined : t('common:needRole', { role: t('common:role.admin') })} onSelect={() => setMerging(true)}><GitMerge />{t('merge.withMenu')}</DropdownMenuItem>
        {a.approved && !a.ignored_at ? <DropdownMenuItem disabled={!can} onSelect={() => setIgn(true)}><EyeOff />{t('pending.ignore')}</DropdownMenuItem> : null}
        <DropdownMenuSeparator />
        <DropdownMenuItem danger disabled={!can} onSelect={() => setDel(true)}><Trash2 />{t('detail.delete')}</DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  ) : null
  // The page: the device's risk and the fix that comes first, then its findings (Findings, default) beside what the device is (the
  // rail); software, services, how Vedette reads it and what it saw are the other tabs. Other modules' blocks plug into Sources and
  // checks (slot device.panels: Last checks, trap hits).
  const tabs = [
    ...(findingsOn ? [{ id: 'findings', label: t('findings:device.tab'), badge: summary?.open ? tabCount(summary.open, t('findings:device.tabCount')) : undefined,
      panel: <FindingsTab id={a.id} summary={summary} review={review} undecided={undecided} activeId={finding} onOpen={openFinding} check={check}
        card={<CheckCard d={d} name={name} waiting={waitingLines} onAdd={(w) => { setAddWith(w); setAdding(true) }} />} /> }] : []),
    ...(findingsOn ? [{ id: 'possible', label: t('findings:tabs.review'), badge: tabCount(review, t('findings:tabs.reviewBadge')),
      panel: <DevicePossible assetId={a.id} /> }] : []),
    { id: 'software', label: t('detail.tabs.software'), badge: tabCount(a.software.length, t('detail.tabs.softwareCount')), panel: (
      <section id="software" aria-label={t('software.title')}>
        <SoftwareList d={d} info={<><p>{t('software.description')}</p><p>{t('software.descriptionInfo')}</p></>}
          listActions={<Button disabled={!can} title={needRole} onClick={() => setAdding(true)}><Plus />{t('software.add')}</Button>} />
      </section>
    ) },
    { id: 'services', label: t('detail.tabs.services'), badge: tabCount(a.services.length, t('detail.tabs.servicesCount')), panel: (
      <section id="services" aria-label={t('services.title')}><Services info={<><p>{t('services.description')}</p><p>{t('services.descriptionInfo')}</p><p>{t('services.descriptionInfo2')}</p></>} asset={a} list={a.services} by={a.is_box ? (/container-only/.test(a.model?.value ?? '') ? 'boxContainer' : 'box') : [...d.observations, ...a.software].some((x) => x.source === 'agent') ? 'agent' : a.fragile ? 'fragile' : 'scan'} /></section>
    ) },
    { id: 'checks', label: t('detail.tabs.checks'), panel: (
      <>
        {/* whether Vedette scans the device by itself, then what else feeds it, then what was checked */}
        <DeviceScanning d={d} />
        {hasSourcesCard(a) ? <DeviceSources d={d} /> : null}
        {/* "Last checks" (scanning) carries "Check this device now"; it reads the device from this page's own data */}
        <Slot name="device.panels" props={{ assetId: a.id, asset: a }} />
      </>
    ) },
    { id: 'observations', label: t('detail.tabs.observations'), panel: (
      <>
        <AddressesSection deviceId={a.id} name={name} isBox={a.is_box} addresses={d.addresses ?? []} />
        <section id="obs" aria-label={t('obs.title')}>
          <Observations list={d.observations} info={<><p>{t('obs.description')}</p><p>{t('obs.descriptionInfo')}</p><p>{t('detail.meta')}</p></>} />
        </section>
      </>
    ) },
  ]
  return (
    <>
      <PageHeader breadcrumbs={crumbs} title={<span className="[overflow-wrap:anywhere]">{name}{nameApplied ? <> <NotConfirmed v={nameApplied} /></> : null}</span>} stories={['S-INV-1', 'S-INV-2', 'S-INV-3']}
        titleAction={<RenameDevice d={d} />}
        lead={badge || a.is_box || d.risk_unavailable || first ? <>
          {a.is_box ? <Tag tone="accent">{t('box.badge')}</Tag> : null}
          <DeviceBadge id={a.id} badge={badge} check={check} label={!summary && d.risk ? `${riskWord(t, d.risk, check)}: ${riskDescription(t, d.risk)}` : undefined} />
          {d.risk_unavailable ? <span>{t('risk.unavailableOne')}</span> : null}
          {first ? <span className="text-ink">{first.rest ? `${t('detail.firstFixOnly', { fix: first.title })} · ${first.rest}` : t('detail.firstFix', { fix: first.title, count: first.count })}</span> : null}
        </> : undefined}
        summary={<span className="flex flex-wrap items-center gap-x-2">
          <span>{headerKind}</span>
          {ip ? <><span aria-hidden className="text-faint">·</span><span className="font-mono text-meta">{ip}</span><CopyButton value={ip} label={t('detail.copyIp')} /></> : null}
          <span aria-hidden className="text-faint">·</span><span title={fmtDateTime(neverSeen(a) ? a.first_seen : a.last_seen)}>{seen}</span>
          {d.check?.state === 'checked' && d.check.checked_at ? <><span aria-hidden className="text-faint">·</span><CheckedWhen check={d.check} /></> : null}
        </span>}
        actions={<>
          {/* the device's CVEs a check can still read (maybe affected or older-build only): one AI check of them all; the button
              hides itself when there are none */}
          <AskAboutLink kind="device" id={a.id} />
          {findingsOn ? <CheckWithAiButton device={a.id} /> : null}
          {first ? <Button variant="primary" onClick={() => openFinding(first.finding)}><Wrench />{t('detail.openFix')}</Button> : null}
          {menu}
        </>} />
      {/* a change whose match was still running when the box answered: what came of it, read until it settled */}
      {/* what the data says of its software, as the last full check stored it */}
      <PairsLine pairs={d.check?.pairs} />
      <LastChange device={{ id: a.id, name }} />
      {a.is_box ? <BoxNotice assetId={a.id} /> : null}
      {/* #829: before the approval, since merging a new row into the known device answers its approval too */}
      <PossibleSameNotice me={{ id: a.id, name, approved: a.approved, ignored: a.ignored_at != null }} list={d.possible_same ?? []} onMerged={onMerged} />
      {a.ignored_at ? <IgnoredNotice d={d} /> : !a.approved ? <Approval d={d} /> : null}
      {declaredSoftwareOnly(a) ? <Notice tone="accent" title={t('declared.title')}>{t('declared.body')}</Notice> : null}
      <DeviceIncidents id={a.id} />
      <div className="grid items-start gap-x-8 gap-y-8 xl:grid-cols-[minmax(0,1fr)_19rem]">
        <div className="min-w-0"><PageTabs label={t('detail.tabs.label')} tabs={tabs} /></div>
        <aside aria-label={t('detail.about')} className="grid min-w-0 gap-4">
          <About d={d} />
          <Notes key={a.notes ?? ''} d={d} />
        </aside>
      </div>
      {findingsOn ? <FindingDrawer id={finding} onClose={() => openFinding(null)} /> : null}
      <AddDeviceDialog open={adding} onOpenChange={(o) => { setAdding(o); if (!o) setAddWith(undefined) }} deviceId={a.id} with={addWith} />
      {merging && admin && !a.is_box ? (
        <MergeFlow start={{ pickFor: { id: a.id, label: name, name: a.name, hostname: a.hostname, vendor: a.vendor, model: a.model, macs: (d.addresses ?? []).map((x) => x.mac).filter((x): x is string => !!x) },
          suggested: (d.possible_same ?? []).map((p) => ({ id: p.id, reason: p.reason, why: p.why })) }} onClose={() => setMerging(false)} onMerged={onMerged} />
      ) : null}
      <DeleteDialog open={del} onOpenChange={setDel} name={name} findings={d.findings_count} pending={act.remove.isPending} agent={d.agent} noMac={!a.mac} seenAt={seenAtOf(a)} onIgnore={() => { setDel(false); setIgn(true) }} error={act.remove}
        onConfirm={(agent) => act.remove.mutate(agent, { onSuccess: () => { toast.success(t('delete.done', { name })); void navigate('/devices') } })} />
      <IgnoreDialog open={ign} onOpenChange={setIgn} name={name} mac={a.mac} findings={d.findings_count} pending={act.ignore.isPending} error={act.ignore}
        onConfirm={() => act.ignore.mutate(true, { onSuccess: (r) => { setIgn(false); words.toast(r.outcome, { said: t('pending.ignored', { name }), device: { id: a.id, name }, here: true }, { description: t('pending.ignoredLater') }) } })} />
    </>
  )
}

export default function DevicePage() {
  const { t } = useTranslation('inventory')
  return (
    <RequireModule module="inventory" fallback={<><PageHeader title={t('off.title')} /><ModuleOff module="inventory">{t('off.body')}</ModuleOff></>}>
      <Body />
    </RequireModule>
  )
}
