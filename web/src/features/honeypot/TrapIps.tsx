import { useEffect, useState, type FormEvent, type ReactNode } from 'react'
import { Link, useSearchParams } from 'react-router'
import { useIsMutating } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { FlaskConical, MoreHorizontal, Plus } from 'lucide-react'
import { InfoTip } from '@/components/common/InfoTip'
import { Notice, Section } from '@/components/common/PageHeader'
import { DataTable, type ColumnDef } from '@/components/common/DataTable'
import { DependencyLink } from '@/components/common/DependencyLink'
import { Drawer } from '@/components/common/Drawer'
import { EmptyState, QueryState } from '@/components/common/States'
import { StateDot, type StateTone } from '@/components/common/StateDot'
import { Tag } from '@/components/common/Tag'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { Checkbox, RadioGroup, RadioItem } from '@/components/ui/checkbox'
import { Field, Input, Label, Select } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { ListRow, RowList } from '@/components/common/ListParts'
import { ApiError } from '@/lib/api'
import { fmtAgo, fmtDateTime, fmtRelative } from '@/lib/format'
import { useCan } from '@/lib/session'
import { SAVE_TRAP_IP, useAddTrapIp, useOverview, useDeleteTrapIp, useEditTrapIp, useTestHit, useTestScan, useToggleTrapIp, useTrapIps } from './api'
import { testAlertToast } from './testAlert'
import { PRESETS, presetDef, portLabel, VENDORS } from './presets'
import { HP_SERVICES, type Hit, type HpOverview, type HpService, type Trap, type TrapIP, type TrapIPsResponse, type TrapPreset, type TrapState, type TrapVendor } from './types'
import { errorText } from '@/lib/errorText'

/** The state the box reports for a trap (never inferred from the switch), as a dot and its words. */
export const TRAP_TONE: Record<TrapState, StateTone> = { listening: 'ok', off: 'off', conflict: 'danger', failed: 'danger', starting: 'accent', stopping: 'accent' }
export function TrapStateDot({ state }: { state: TrapState }) {
  const { t } = useTranslation('honeypot')
  return <StateDot tone={TRAP_TONE[state]} pulse={state === 'starting' || state === 'stopping'}>{t(`state.${state}`)}</StateDot>
}

type FieldId = 'preset' | 'name' | 'ip' | 'vendor' | 'services' | 'form'
/** Which field a server error belongs to (each error under its own field; the rest above the buttons). */
const FIELD_OF: Record<string, FieldId> = {
  bad_preset: 'preset', bad_name: 'name', name_in_use: 'name', bad_vendor: 'vendor', bad_services: 'services',
  bad_ip: 'ip', no_lan: 'ip', ip_outside_lan: 'ip', ip_is_box: 'ip', ip_is_gateway: 'ip', ip_in_use: 'ip',
}
const INPUT_ID: Record<Exclude<FieldId, 'form'>, string> = { preset: 'tip-preset-file_server', name: 'tip-name', ip: 'tip-ip', vendor: 'tip-vendor', services: 'tip-svc-smb' }

/**
 * The Traps tab (S-HP-1, S-HP-2): the Trap IPs that exist, then the services they answer on with their tests, scan detection and
 * the scanner exclusion. Only what is set up is listed: the looks and the 18 services are choices in the Add drawer, where the looks
 * your inventory suggests come first.
 */
export default function TrapsTab({ hits, lan, lanKnown = true }: { hits: Hit[]; lan: string; lanKnown?: boolean }) {
  const { t } = useTranslation('honeypot')
  const q = useTrapIps()
  const ov = useOverview()
  const admin = useCan('admin') // /devices/setup is the admin's
  return (
    <>
      {/* §0: a Trap IP goes on the LAN range; while the box does not know it, the way to the exact field */}
      {lanKnown ? null : admin ? <DependencyLink className="mb-4" reason={t('trapIp.noLan')} to="/scans?tab=policy#range-input" label={t('trapIp.noLanLink')} />
        : <p className="mb-4 text-meta text-muted">{t('trapIp.noLan')} {t('trapIp.noLanAskAdmin')}</p>}
      <QueryState query={q}>{(d) => <QueryState query={ov}>{(o) => <Inner data={d} overview={o} hits={hits} lan={lan} />}</QueryState>}</QueryState>
    </>
  )
}

type Editing = { mode: 'add'; preset: TrapPreset } | { mode: 'edit'; item: TrapIP } | null

function Inner({ data, overview, hits, lan }: { data: TrapIPsResponse; overview: HpOverview; hits: Hit[]; lan: string }) {
  const { t } = useTranslation('honeypot')
  const admin = useCan('admin')
  const toggle = useToggleTrapIp()
  const [removing, setRemoving] = useState<TrapIP | null>(null)
  // ?add=<look> (or add=suggested) opens the Add drawer on that look: the action of a coverage gap elsewhere
  const [params, setParams] = useSearchParams()
  const asked = params.get('add')
  const firstLook = data.suggestions[0]?.preset ?? 'file_server'
  const [editing, setEditing] = useState<Editing>(() => {
    if (!admin) return null
    if (asked) {
      const preset = asked === 'suggested' ? firstLook : PRESETS.find((p) => p.id === asked)?.id
      return preset ? { mode: 'add', preset } : null
    }
    return typeof location !== 'undefined' && location.hash === '#trap-ip-add' ? { mode: 'add', preset: firstLook } : null
  })
  useEffect(() => {
    if (asked) setParams((p) => { p.delete('add'); return p }, { replace: true })
  }, [asked, setParams])
  const needAdmin = admin ? undefined : t('common:needRole', { role: t('common:role.admin') })
  const firstSmb = overview.smb_name ? data.items.find((x) => x.enabled && x.name === overview.smb_name && x.services.includes('smb')) : undefined
  const add = () => setEditing({ mode: 'add', preset: firstLook })
  const addButton = <Button id="trap-ip-add" variant="primary" disabled={!admin} title={needAdmin} onClick={add}><Plus />{t('trapIp.add')}</Button>
  const suggested = data.suggestions.map((s) => t(`trapIp.preset.${s.preset}`))
  // what the list's search reads: the name, the address, the look, the vendor and the services
  const searchCols: ColumnDef<TrapIP>[] = [{ id: 'text', accessorFn: (d) => [d.name, d.ip, t(`trapIp.preset.${d.preset}`), d.vendor ?? '', d.services.join(' '), d.reason ?? ''].join(' ') }]
  return (
    <>
      <Section id="trap-ips" title={t('trapIp.title')} description={t('trapIp.description', { lan })} info={<><p>{t('trapIp.descriptionInfo')}</p><p>{t('trapIp.noneInfo')}</p></>}>
        <DataTable urlKey="trap-ips" caption={t('trapIp.listLabel')} data={data.items} columns={searchCols} pageSize={25} actions={addButton}
          empty={(
            <EmptyState title={t('start.title')} info={t('start.info', { lan })}>
              <ol className="mt-1 grid list-decimal gap-1 pl-5 text-left">
                <li>{t('start.step1', { lan })}</li>
                <li>{t('start.step2')}</li>
                <li>{t('start.step3')}</li>
              </ol>
            </EmptyState>
          )}
          list={(d) => <TrapIpRow d={d} smbNamed={firstSmb?.id === d.id} admin={admin} needAdmin={needAdmin} toggle={toggle}
            onEdit={() => setEditing({ mode: 'edit', item: d })} onRemove={() => setRemoving(d)} />} />
        {suggested.length ? (
          <p className="mt-3 flex flex-wrap items-center gap-x-2 text-meta text-muted" data-testid="trap-suggestions">
            <span>{t('trapIp.suggestLine', { looks: suggested.length > 2 ? t('trapIp.andMore', { first: suggested.slice(0, 2).join(', '), count: suggested.length - 2 }) : suggested.join(t('trapIp.and')) })}</span>
            {admin ? <button type="button" className="link-action" onClick={add}>{t('trapIp.suggestAction')}</button> : null}
          </p>
        ) : null}
        {!admin ? <p className="mt-3 text-meta text-muted">{t('needAdmin')}</p> : null}
      </Section>

      <ServicesSection data={overview} hits={hits} trapIps={data.items} />

      <Exclusion data={overview} />

      <Drawer open={!!editing} onOpenChange={(o) => { if (!o) setEditing(null) }}
        title={editing?.mode === 'edit' ? t('trapIp.form.editTitle', { name: editing.item.name }) : t('trapIp.form.addTitle')}
        footer={editing ? <>
          <Button type="button" onClick={() => setEditing(null)}>{t('trapIp.form.cancel')}</Button>
          <SubmitButton editing={editing} />
        </> : null}>
        {editing ? <TrapIpForm key={editing.mode === 'edit' ? editing.item.id : `add-${editing.preset}`} data={data} editing={editing} onDone={() => setEditing(null)} /> : null}
      </Drawer>
      <RemoveTrapIp item={removing} onClose={() => setRemoving(null)} />
    </>
  )
}

/** The drawer's Add / Save, outside the form (in the drawer's footer), tied to it by `form`. */
function SubmitButton({ editing }: { editing: NonNullable<Editing> }) {
  const { t } = useTranslation('honeypot')
  const busy = useIsMutating({ mutationKey: SAVE_TRAP_IP }) > 0
  return <Button type="submit" form="trap-ip-form" variant="primary" busy={busy} busyLabel={t(editing.mode === 'edit' ? 'common:busy.saving' : 'common:busy.adding')}>{editing.mode === 'edit' ? t('trapIp.form.save') : t('trapIp.form.add')}</Button>
}

function TrapIpRow({ d, smbNamed, admin, needAdmin, toggle, onEdit, onRemove }: { d: TrapIP; smbNamed: boolean; admin: boolean; needAdmin?: string; toggle: ReturnType<typeof useToggleTrapIp>; onEdit: () => void; onRemove: () => void }) {
  const { t } = useTranslation('honeypot')
  const [open, setOpen] = useState(false)
  const look = `${t(`trapIp.preset.${d.preset}`)}${d.vendor ? ` · ${t(`trapIp.vendor.${d.vendor}`)}` : ''}`
  const services = d.services.map((s) => `${t(`service.${s}`).split(' (')[0]} ${portLabel(s)}`).join(', ')
  return (
    <ListRow toggle={{ open, onToggle: () => setOpen((v) => !v), label: t('trapIp.showDetails', { name: d.name }), controls: `trap-ip-${d.id}` }}
      title={d.name} sub={<span className="font-mono tabular-nums">{d.ip}</span>} badges={<TrapStateDot state={d.state} />} off={!d.enabled}
      meta={[
        <>{look}<span aria-hidden>·</span>{services || t('trapIp.noServices')}{smbNamed ? <Tag>{t('trapIp.smbShare')}</Tag> : null}</>,
        // the box words a reason as a clause ("the host has not confirmed…"): shown on its own line, it starts as a sentence
        d.reason ? <span className={d.state === 'failed' || d.state === 'conflict' ? 'text-danger' : undefined}>{d.reason.charAt(0).toUpperCase() + d.reason.slice(1)}</span>
          : d.last_hit_at ? <span title={fmtDateTime(d.last_hit_at)}>{t('trapIp.lastTouched', { when: fmtAgo(d.last_hit_at) })}</span> : null,
      ]}
      actions={<>
        <Switch checked={d.enabled} disabled={!admin} pending={toggle.isPending && toggle.variables?.id === d.id} failed={toggle.isError && toggle.variables?.id === d.id} title={needAdmin} aria-label={t('trapIp.switchLabel', { name: d.name })}
          onCheckedChange={(v) => toggle.mutate({ id: d.id, enabled: v }, { onError: (e) => toast.error(errorText(e)) })} />
        <DropdownMenu>
          <DropdownMenuTrigger asChild><Button size="icon" variant="ghost" aria-label={t('trapIp.menuLabel', { name: d.name })} title={t('trapIp.menuLabel', { name: d.name })}><MoreHorizontal /></Button></DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            <DropdownMenuItem disabled={!admin} onSelect={onEdit} aria-label={t('trapIp.editLabel', { name: d.name })}>{t('common:edit')}</DropdownMenuItem>
            <DropdownMenuItem danger disabled={!admin} onSelect={onRemove} aria-label={t('trapIp.deleteLabel', { name: d.name })}>{t('common:delete')}</DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </>}
      panel={<TrapIpDetails d={d} />} />
  )
}

/** Delete a Trap IP, after a confirmation: the address stops answering, its hits stay. */
function RemoveTrapIp({ item, onClose }: { item: TrapIP | null; onClose: () => void }) {
  const { t } = useTranslation('honeypot')
  const del = useDeleteTrapIp()
  return (
    <Dialog open={!!item} onOpenChange={(o) => { if (!o) onClose() }}>
      {item ? (
        <DialogContent title={t('trapIp.removeTitle', { name: item.name })} description={t('trapIp.removeBody', { ip: item.ip })}>
          <DialogFooter error={del}>
            <Button onClick={onClose}>{t('common:cancel')}</Button>
            <Button variant="danger" busy={del.isPending} busyLabel={t('common:busy.deleting')} onClick={() => del.mutate(item.id, { onSuccess: () => { toast.success(t('trapIp.deleted', { name: item.name })); onClose() } })}>{t('common:delete')}</Button>
          </DialogFooter>
        </DialogContent>
      ) : null}
    </Dialog>
  )
}

/** The services the Trap IPs that are on answer (only those), each with its Test trap; scan detection with Test scan. */
function ServicesSection({ data, hits, trapIps }: { data: HpOverview; hits: Hit[]; trapIps: TrapIP[] }) {
  const { t } = useTranslation('honeypot')
  const operator = useCan('operator')
  const test = useTestHit()
  const scan = useTestScan()
  const svc = (s: HpService) => t(`service.${s}`)
  const on = data.traps.filter((x) => x.enabled)
  const lastScan = hits.find((h) => h.kind === 'scan' && !h.is_test)
  const needOperator = operator ? undefined : t('common:needRole', { role: t('common:role.operator') })
  const scanReason = needOperator ?? (trapIps.filter((x) => x.enabled).length < 2 ? t('trapIp.scan.needDecoys') : undefined)
  function doTest(trap: Trap) {
    test.mutate(trap.service, {
      onSuccess: (hit) => testAlertToast(t, t('traps.testToast', { service: svc(trap.service) }), hit),
      onError: (e) => toast.error(errorText(e)),
    })
  }
  const testBtn = (tr: Trap) => {
    const reason = needOperator ?? (tr.state === 'conflict' ? t('traps.testConflictReason') : undefined)
    return <Button size="sm" variant="ghost" disabled={!!reason || test.isPending} busy={test.isPending && test.variables === tr.service} busyLabel={t('common:busy.testing')} title={reason} aria-label={t('traps.testLabel', { service: svc(tr.service) })} onClick={() => doTest(tr)}><FlaskConical />{t('traps.testShort')}</Button>
  }
  // why a Test button below is off, said under the list
  const testOff = needOperator ?? (on.some((x) => x.state === 'conflict') ? t('traps.testConflictReason') : undefined)
  if (!trapIps.length) return null
  // one compact row per service; the Trap IPs column only when more than one is on (with one, every row would name it)
  const several = trapIps.filter((x) => x.enabled).length > 1
  const columns: ColumnDef<Trap>[] = [
    { id: 'service', header: t('traps.col.service'), accessorFn: (r) => svc(r.service), cell: ({ row: { original: r } }) => <span className="flex min-w-0 items-baseline gap-2"><span className="truncate font-medium">{svc(r.service)}</span><span className="text-caption text-faint tabular-nums">{portLabel(r.service)}</span></span> },
    ...(several ? [{ id: 'traps', header: t('traps.col.trapIps'), accessorFn: (r) => r.trap_ips.join(', '), cell: ({ row }) => <span className="block max-w-64 truncate text-meta text-muted" title={row.original.trap_ips.join(', ')}>{row.original.trap_ips.join(', ')}</span> } satisfies ColumnDef<Trap>] : []),
    { id: 'state', header: t('traps.col.state'), accessorFn: (r) => r.state, cell: ({ row }) => <TrapStateDot state={row.original.state} /> },
    { id: 'hits', header: () => <span className="block text-right">{t('traps.col.hits')}</span>, accessorFn: (r) => r.hits_7d, cell: ({ row: { original: r } }) => <span className="block text-right text-meta tabular-nums">{r.hits_7d.toLocaleString('en-US')}</span> },
    { id: 'last', header: t('traps.col.last'), accessorFn: (r) => r.last_hit_at ?? '', cell: ({ row }) => <span className="whitespace-nowrap text-meta text-muted">{row.original.last_hit_at ? fmtAgo(row.original.last_hit_at) : '–'}</span> },
    { id: 'test', header: () => <span className="sr-only">{t('traps.test')}</span>, enableSorting: false, cell: ({ row }) => <span className="flex justify-end">{testBtn(row.original)}</span> },
  ]
  return (
    <Section id="services" title={t('traps.title')} description={t('traps.description')} info={<>
      <p>{t('traps.descriptionInfo')}</p><p>{t('traps.testNote')}</p>
      <p>{data.smb_name ? t('traps.smbName', { name: data.smb_name }) : t('traps.smbNone')} {data.smb_name ? t('traps.smbNameInfo') : null}</p>
      <p>{data.http_page ? t('traps.httpPage', { page: t(`traps.page.${data.http_page}`) }) : t('traps.httpNone')} {data.http_page ? t('traps.httpPageInfo') : null}</p>
      <p>{t('traps.banners')} {t('traps.bannersInfo')}</p>
    </>}>
      <DataTable urlKey="trap-services" caption={t('traps.caption')} data={on} columns={columns} pageSize={Math.max(on.length, 1)} fillColumn="service"
        empty={<p className="text-meta text-muted">{t('traps.noneOn')}</p>} />
      {testOff && on.length ? <p className="mt-2 text-meta text-muted">{testOff}</p> : null}
      <div className="mt-3"><RowList boxed label={t('trapIp.scan.title')}>
        <ListRow title={t('trapIp.scan.title')} badges={<InfoTip topic={t('trapIp.scan.title')}>{t('trapIp.scan.bodyInfo')}</InfoTip>}
          meta={[t('trapIp.scan.body'), !needOperator && scanReason ? scanReason : lastScan ? t('trapIp.scan.last', { when: fmtAgo(lastScan.ts), src: lastScan.src_name ?? lastScan.src_ip, trapIps: lastScan.trap_hostname || lastScan.trap_ip }) : t('trapIp.scan.never')]}
          actions={<Button size="sm" disabled={!!scanReason} busy={scan.isPending} busyLabel={t('common:busy.testing')} title={scanReason} onClick={() => scan.mutate(undefined, { onSuccess: (hit) => testAlertToast(t, t('trapIp.scan.testToast'), hit), onError: (e) => toast.error(errorText(e)) })}>
            <FlaskConical />{t('trapIp.scan.test')}
          </Button>} />
      </RowList></div>
    </Section>
  )
}

/** Vedette's own scanner never counts as a hit: one quiet line, the reason behind the ⓘ. */
function Exclusion({ data }: { data: HpOverview }) {
  const { t } = useTranslation('honeypot')
  return (
    <div id="exclusion" className="flex flex-wrap items-center gap-1 text-meta text-faint">
      {t('exclusion.line', { name: data.box.name, ip: data.box.ip ? ` (${data.box.ip})` : '', count: data.ignored_7d })}
      <InfoTip topic={t('exclusion.title')}><p>{t('exclusion.descriptionInfo')}</p><p>{t('exclusion.whyBody')}</p></InfoTip>
    </div>
  )
}

/** `example` when no Trap IP has it, else the example with the first free number: BUILD-SRV-02 → BUILD-SRV-03, FILESRV-OLD → FILESRV-OLD-2
 *  (at most 15 characters, the NetBIOS limit). */
function freeName(example: string, taken: string[]): string {
  if (!taken.includes(example.toUpperCase())) return example
  const m = /^(.*?)(\d+)$/.exec(example)
  for (let n = m ? Number(m[2]) + 1 : 2; n < 100; n++) {
    const tail = m ? String(n).padStart(m[2]!.length, '0') : `-${n}`
    const name = `${(m ? m[1]! : example).slice(0, 15 - tail.length)}${tail}`
    if (!taken.includes(name.toUpperCase())) return name
  }
  return ''
}

function TrapIpForm({ data, editing, onDone }: { data: TrapIPsResponse; editing: NonNullable<Editing>; onDone: () => void }) {
  const { t } = useTranslation('honeypot')
  const add = useAddTrapIp()
  const edit = useEditTrapIp()
  const cur = editing.mode === 'edit' ? editing.item : null
  const [preset, setPreset] = useState<TrapPreset>(cur?.preset ?? (editing.mode === 'add' ? editing.preset : 'file_server'))
  // A new Trap IP starts with a free name of its look (FILESRV-OLD, NAS-ARCHIVE …); while the person has not typed one, the name
  // follows the look they pick, so a trap that answers SSH is not left named like a file server.
  const taken = data.items.filter((x) => x.id !== cur?.id).map((x) => x.name.toUpperCase())
  const suggested = (p: TrapPreset) => freeName(presetDef(p).example, taken)
  const [name, setName] = useState(cur?.name ?? suggested(preset))
  const [named, setNamed] = useState(!!cur)
  const [ip, setIp] = useState(cur?.ip ?? '')
  const [vendor, setVendor] = useState<TrapVendor | null>(cur ? cur.vendor : presetDef(preset).vendor)
  const [services, setServices] = useState<HpService[]>(cur?.services ?? presetDef(preset).services)
  const [errors, setErrors] = useState<Partial<Record<FieldId, string>>>({})
  const def = presetDef(preset)
  const suggestion = (p: TrapPreset) => data.suggestions.find((x) => x.preset === p)
  const oui = VENDORS.find((v) => v.id === vendor)?.oui

  function pickPreset(p: TrapPreset) {
    setPreset(p)
    if (!named) setName(suggested(p))
    const d = presetDef(p)
    if (p !== 'custom') { setServices(d.services); setVendor(d.vendor) }
    setErrors((e) => ({ ...e, preset: undefined, services: undefined, vendor: undefined }))
  }
  function flip(s: HpService, on: boolean) {
    setServices((l) => (on ? HP_SERVICES.filter((x) => x === s || l.includes(x)) : l.filter((x) => x !== s)))
    setErrors((e) => ({ ...e, services: undefined }))
  }
  function focus(f: FieldId) { if (f !== 'form') document.getElementById(INPUT_ID[f])?.focus() }

  function submit(e: FormEvent) {
    e.preventDefault()
    // The empty fields are said at once, each under its own field; the rest the server checks (the same rules as the box).
    const local: Partial<Record<FieldId, string>> = {}
    if (!name.trim()) local.name = t('trapIp.form.nameRequired', { example: def.example })
    if (!ip.trim()) local.ip = t('trapIp.form.ipRequired')
    if (!services.length) local.services = t('trapIp.form.servicesRequired')
    setErrors(local)
    const first = (['name', 'ip', 'services'] as const).find((f) => local[f])
    if (first) { focus(first); return }
    const b = { name: name.trim(), ip: ip.trim(), preset, vendor, services }
    const onError = (er: unknown) => {
      const f = er instanceof ApiError ? FIELD_OF[er.code] ?? 'form' : 'form'
      setErrors({ [f]: errorText(er) })
      focus(f)
    }
    if (cur) edit.mutate({ id: cur.id, ...b }, { onSuccess: (x) => { toast.success(t('trapIp.saved', { name: x.name })); onDone() }, onError })
    else add.mutate(b, { onSuccess: (x) => { toast.success(t('trapIp.added', { name: x.name })); onDone() }, onError })
  }

  const ipHint = data.spare_ips.length ? t(data.spare_checked ? 'trapIp.form.ipHint' : 'trapIp.form.ipHintUnchecked', { ips: data.spare_ips.join(', ') }) : t('trapIp.form.ipHintNone')
  const ipInfo = t(data.spare_ips.length ? (data.spare_checked ? 'trapIp.form.ipHintInfo' : 'trapIp.form.ipHintUncheckedInfo') : 'trapIp.form.ipHintNoneInfo')
  const described = (f: Exclude<FieldId, 'form'>, id: string) => (errors[f] ? `${id}-error` : `${id}-hint`)
  return (
    // inline-form-guard: the form is the body of the Add / Change drawer (a dialog sheet over the list), its buttons in the drawer footer
    <form id="trap-ip-form" onSubmit={submit} noValidate className="grid gap-5 px-5 py-4.5">
        <fieldset className="grid gap-2" aria-describedby={errors.preset ? 'tip-preset-error' : 'tip-preset-hint'}>
          <legend className="mb-1 text-sm font-medium">{t('trapIp.form.preset')}</legend>
          <p id="tip-preset-hint" className="-mt-1 text-meta text-muted">{t('trapIp.form.presetHint')}</p>
          <RadioGroup value={preset} onValueChange={(v) => pickPreset(v as TrapPreset)} aria-label={t('trapIp.form.preset')} className="gap-0 divide-y divide-rule rounded-md border border-rule">
            {[...data.suggestions.map((x) => presetDef(x.preset)), ...PRESETS.filter((p) => !suggestion(p.id))].map((p) => {
              const s = suggestion(p.id)
              return (
                <label key={p.id} htmlFor={`tip-preset-${p.id}`} className="flex cursor-pointer items-start gap-3 px-3 py-2.5 hover:bg-sunken">
                  <RadioItem id={`tip-preset-${p.id}`} value={p.id} className="mt-0.5" />
                  <span className="grid min-w-0 gap-0.5">
                    <span className="flex flex-wrap items-center gap-2 text-sm font-medium text-ink">{t(`trapIp.preset.${p.id}`)}{s ? <Tag tone="accent">{t('trapIp.suggested')}</Tag> : null}</span>
                    <span className="text-meta text-muted">{s ? t('trapIp.suggestItem', { count: s.count, type: t(`trapIp.preset.${p.id}`), names: s.examples.join(', ') }) : p.services.length ? p.services.map((x) => t(`service.${x}`).split(' (')[0]).join(', ') : t('trapIp.form.customHint')}</span>
                  </span>
                </label>
              )
            })}
          </RadioGroup>
          {errors.preset ? <p id="tip-preset-error" className="text-meta text-danger">{errors.preset}</p> : null}
        </fieldset>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label={t('trapIp.form.name')} htmlFor="tip-name" hint={t('trapIp.form.nameHint')} info={t('trapIp.form.nameHintInfo')} error={errors.name}>
            <Input id="tip-name" value={name} onChange={(e) => { setName(e.target.value); setNamed(true); setErrors((x) => ({ ...x, name: undefined })) }} maxLength={15} autoComplete="off" spellCheck={false}
              placeholder={t('trapIp.form.namePlaceholder', { example: def.example })} aria-invalid={errors.name ? true : undefined} aria-describedby={described('name', 'tip-name')} />
          </Field>
          <Field label={t('trapIp.form.ip')} htmlFor="tip-ip" hint={ipHint} info={ipInfo} error={errors.ip}>
            <Input id="tip-ip" value={ip} onChange={(e) => { setIp(e.target.value); setErrors((x) => ({ ...x, ip: undefined })) }} inputMode="decimal" autoComplete="off"
              placeholder={data.spare_ips[0] ? t('trapIp.form.ipPlaceholder', { ip: data.spare_ips[0] }) : undefined} aria-invalid={errors.ip ? true : undefined} aria-describedby={described('ip', 'tip-ip')} />
          </Field>
          <Field label={t('trapIp.form.vendor')} htmlFor="tip-vendor" hint={vendor && oui ? t('trapIp.form.vendorHint', { oui, vendor: t(`trapIp.vendor.${vendor}`) }) : t('trapIp.form.vendorHintNone')} error={errors.vendor}>
            <Select id="tip-vendor" value={vendor ?? ''} onChange={(e) => { setVendor((e.target.value || null) as TrapVendor | null); setErrors((x) => ({ ...x, vendor: undefined })) }} aria-invalid={errors.vendor ? true : undefined} aria-describedby={described('vendor', 'tip-vendor')}>
              <option value="">{t('trapIp.vendor.none')}</option>
              {VENDORS.map((v) => <option key={v.id} value={v.id}>{t(`trapIp.vendor.${v.id}`)}</option>)}
            </Select>
          </Field>
        </div>
        <fieldset className="grid gap-2" aria-describedby={errors.services ? 'tip-services-error' : 'tip-services-hint'}>
          <legend className="mb-1 flex items-center gap-1 text-sm font-medium">{t('trapIp.form.services')}<InfoTip topic={t('trapIp.form.services')}>{t('trapIp.form.servicesHintInfo')}</InfoTip></legend>
          <div className="grid grid-cols-2 gap-x-5 gap-y-2">
            {HP_SERVICES.map((s) => (
              <div key={s} className="flex items-center gap-2">
                <Checkbox id={`tip-svc-${s}`} checked={services.includes(s)} onCheckedChange={(c) => flip(s, c === true)} />
                <Label htmlFor={`tip-svc-${s}`} className="font-normal">{t(`service.${s}`)} <span className="text-muted tabular-nums">{portLabel(s)}</span></Label>
              </div>
            ))}
          </div>
          {errors.services ? <p id="tip-services-error" className="text-meta text-danger">{errors.services}</p> : <p id="tip-services-hint" className="text-meta text-muted">{t('trapIp.form.servicesHint')}</p>}
        </fieldset>
        {errors.form ? <Notice tone="danger" role="alert" className="mb-0" title={errors.form} /> : null}
    </form>
  )
}

/** Where a Trap IP lives and what it shows the network (B2): looks, MAC and the vendor a scanner reads from it, open services, link, last touch, device. */
function TrapIpDetails({ d }: { d: TrapIP }) {
  const { t } = useTranslation('honeypot')
  const svc = (l: HpService[]) => l.map((s) => `${t(`service.${s}`)} ${portLabel(s)}`).join(', ')
  const listening = d.state === 'listening'
  const allOpen = listening && d.open_services.some((s) => !d.services.includes(s))
  const mac = !d.mac ? <span className="text-muted">{t('trapIp.where.macNone')}</span>
    : <span className="tabular-nums">{d.mac_vendor ? t('trapIp.where.macVendor', { mac: d.mac, vendor: d.mac_vendor }) : t('trapIp.where.macLocal', { mac: d.mac })}</span>
  const where = !d.attachment ? <span className="text-muted">{t('trapIp.where.attachedNone')}</span>
    : <>{d.attachment.parent ? t('trapIp.where.attachedMacvlan', { link: d.attachment.link, parent: d.attachment.parent }) : t('trapIp.where.attachedMacvlanNoParent', { link: d.attachment.link })} <InfoTip topic={t('trapIp.where.attached')}>{t('trapIp.where.attachedMacvlanInfo')}</InfoTip></>
  const rows: { k: string; label: string; value: ReactNode }[] = [
    { k: 'looks', label: t('trapIp.where.looks'), value: `${t(`trapIp.preset.${d.preset}`)}${d.vendor ? ` · ${t(`trapIp.vendor.${d.vendor}`)}` : ''}` },
    { k: 'mac', label: t('trapIp.where.mac'), value: mac },
    { k: 'open', label: t('trapIp.where.open'), value: d.open_services.length ? <>{svc(d.open_services)}{allOpen ? <span className="flex items-center gap-1 text-muted">{t('trapIp.where.openAll')}<InfoTip topic={t('trapIp.where.open')}>{t('trapIp.where.openAllInfo')}</InfoTip></span> : null}</> : <span className="text-muted">{t('trapIp.where.openNone')}</span> },
    { k: 'attached', label: t('trapIp.where.attached'), value: where },
    { k: 'last', label: t('trapIp.where.lastHit'), value: d.last_hit_at ? <time dateTime={d.last_hit_at} title={fmtDateTime(d.last_hit_at)}>{fmtRelative(d.last_hit_at)}</time> : <span className="text-muted">{t('trapIp.where.lastHitNever')}</span> },
  ]
  if (d.device_id) rows.push({ k: 'device', label: t('trapIp.where.device'), value: <Link className="link" to={`/devices/${d.device_id}`}>{t('trapIp.where.deviceLink', { name: d.device_name ?? d.ip })}</Link> })
  return (
    <dl aria-label={t('trapIp.detailsLabel', { name: d.name })} className="grid gap-x-6 gap-y-1 rounded-md bg-subtle px-3 py-2.5 text-meta sm:grid-cols-[max-content_1fr]">
      {rows.map((r) => (
        <div key={r.k} className="contents">
          <dt className="text-muted">{r.label}</dt>
          <dd className="min-w-0 break-words">{r.value}</dd>
        </div>
      ))}
    </dl>
  )
}
