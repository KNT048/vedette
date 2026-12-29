// Scans › Scan policy, Devices: the devices included in the automatic scans one by one (their network scan turned on), read from the
// server (GET /inventory/devices?scan=included, filtered before the list is capped). Each says where it is now, whether the inclusion
// follows the device (bound by its MAC or its agent) or its address, whether it is paused, and whether a network covers it too. The
// same switch as the device page's "Scan automatically": one setting, two views.
import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useOutcomeWords } from '@/components/common/ActionResult'
import { Plus, X } from 'lucide-react'
import { Chip } from '@/components/common/StatusChip'
import { DataTable, type ColumnDef } from '@/components/common/DataTable'
import { ListRow } from '@/components/common/ListParts'
import { Notice } from '@/components/common/PageHeader'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Dialog, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { Field, Input, Label } from '@/components/ui/input'
import { useDevicesWhere } from '@/features/inventory/api'
import { AddDialog } from '@/features/inventory/AddDialog'
import { observedName } from '@/features/inventory/nameOf'
import type { DeviceRow } from '@/features/inventory/types'
import { kindLabel } from '@/lib/deviceTypes'
import { errorText } from '@/lib/errorText'
import { useRunDiscovery, useSetDeviceScan } from './api'
import { useSettled } from './ScopeLists'

/** The most devices one check takes: "Scan them now too" checks the first ones now, the rest in the next scan window. */
const MAX_CHECK = 64

const PAUSED = new Set(['address_doubt', 'agent_address'])
/** An inclusion follows the device when the box knows it by more than its address: its MAC, or an agent. */
const follows = (d: DeviceRow) => !!d.mac || d.sources.some((s) => s === 'osquery' || s === 'wazuh')
const nameOfRow = (d: DeviceRow) => observedName(d, kindLabel(d.kind))

export function PolicyDevices({ disabled }: { disabled: boolean }) {
  const { t } = useTranslation('scanning')
  const q = useDevicesWhere('scan=included')
  const [adding, setAdding] = useState(false)
  const [byAddress, setByAddress] = useState(false)
  const [removing, setRemoving] = useState<DeviceRow | null>(null)
  const items = q.data?.items ?? []
  const columns: ColumnDef<DeviceRow, string>[] = [
    { id: 'name', header: t('policyDevices.colName'), accessorFn: (d) => `${nameOfRow(d)} ${d.ip} ${d.mac ?? ''}` },
  ]
  const add = disabled ? null : (
    <span className="flex flex-wrap gap-2">
      <Button onClick={() => setAdding(true)}><Plus />{t('policyDevices.add')}</Button>
      <Button variant="ghost" onClick={() => setByAddress(true)}>{t('policyDevices.byAddress')}</Button>
    </span>
  )
  return (
    // the list sits inside the policy form: Enter in its search never saves the form
    <div className="grid gap-2" onKeyDown={(e) => { if (e.key === 'Enter' && (e.target as HTMLElement).tagName === 'INPUT') e.preventDefault() }}>
      {q.isError ? <p role="alert" className="text-meta text-danger">{errorText(q.error)}</p>
        : !q.data ? <p className="text-meta text-muted">{t('common:loading')}</p>
        : (
          <DataTable urlKey="policy-devices" caption={t('policyDevices.list')} data={items} columns={columns} pageSize={25} actions={add}
            empty={<p className="text-meta text-muted">{t('policyDevices.none')}</p>}
            list={(d) => <IncludedRow d={d} disabled={disabled} onRemove={() => setRemoving(d)} />} />
        )}
      {adding ? <PickDevicesDialog included={new Set(items.map((d) => d.id))} onClose={() => setAdding(false)} /> : null}
      {removing ? <RemoveDialog d={removing} onClose={() => setRemoving(null)} /> : null}
      <AddDialog open={byAddress} onOpenChange={setByAddress} method="manual" />
    </div>
  )
}

/** One included device: its name and where it is now, how the inclusion follows it, and whether it is paused or inside a network. */
function IncludedRow({ d, disabled, onRemove }: { d: DeviceRow; disabled: boolean; onRemove: () => void }) {
  const { t } = useTranslation('scanning')
  const s = d.scan_scope
  const paused = !!s && PAUSED.has(s.reason)
  const why = paused ? <span className="text-warn">{t(`deviceScan.reason.${s!.reason}`)}</span>
    : s?.reason === 'excluded' ? t('deviceScan.reason.excluded')
    : s?.inside_cidr ? t('policyDevices.alsoInside', { cidr: s.inside_cidr }) : null
  return (
    <ListRow testId="policy-device" title={nameOfRow(d)} to={`/devices/${encodeURIComponent(d.id)}`}
      sub={d.ip && d.ip !== '—' ? d.ip : t('policyDevices.noIp')}
      badges={paused ? <Chip tone="warn">{t('policyDevices.paused')}</Chip> : null}
      meta={[t(follows(d) ? 'policyDevices.follows' : 'policyDevices.byAddressLine'), why]}
      actions={disabled ? null : <Button size="sm" variant="ghost" aria-label={t('policyDevices.removeNamed', { name: nameOfRow(d) })} onClick={onRemove}><X />{t('policyDevices.remove')}</Button>} />
  )
}

/** Remove one device from the list (PUT /inventory/devices/{id}/sources): one a sensor found inside a network goes back to the default,
 *  so it is still scanned through that network, and the dialog says so; any other is turned off, since an added device is scanned
 *  automatically by default. */
function RemoveDialog({ d, onClose }: { d: DeviceRow; onClose: () => void }) {
  const { t } = useTranslation('scanning')
  const set = useSetDeviceScan()
  const say = useOutcomeWords()
  const inside = d.origin === 'manual' ? undefined : d.scan_scope?.inside_cidr
  const name = nameOfRow(d)
  return (
    <Dialog open onOpenChange={(v) => { if (!v) onClose() }}>
      <DialogContent title={t('policyDevices.removeTitle', { name })} description={inside ? t('policyDevices.removeInside', { cidr: inside }) : t('policyDevices.removeBody')}>
        <DialogFooter error={set}>
          <Button onClick={onClose}>{t('common:cancel')}</Button>
          <Button variant="primary" busy={set.isPending} busyLabel={t('common:busy.removing')}
            onClick={() => set.mutate({ ids: [d.id], scan: inside ? 'default' : 'off' }, { onSuccess: (r) => { say.toast(r.outcome, { said: t('policyDevices.removed', { name }), device: { id: d.id, name } }); onClose() } })}>{t('policyDevices.removeConfirm')}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

/** "+ Add devices": search the inventory (on the server), tick devices, include them; "Scan them now too" (ticked) asks for their
 *  check at once (the first 64; the next scan window checks the rest). */
function PickDevicesDialog({ included, onClose }: { included: Set<string>; onClose: () => void }) {
  const { t } = useTranslation('scanning')
  const id = useId()
  const [text, setText] = useState('')
  const [picked, setPicked] = useState<Map<string, DeviceRow>>(new Map())
  const [now, setNow] = useState(true)
  const q = useSettled(text.trim())
  const found = useDevicesWhere(q ? `q=${encodeURIComponent(q)}` : 'approved=true')
  const set = useSetDeviceScan()
  const say = useOutcomeWords()
  const run = useRunDiscovery()
  // a device that can be included: not already, not the box, with an address
  const rows = (found.data?.items ?? []).filter((d) => !included.has(d.id) && !d.is_box).slice(0, 50)
  const toggle = (d: DeviceRow, v: boolean) => setPicked((m) => { const n = new Map(m); if (v) n.set(d.id, d); else n.delete(d.id); return n })
  const ids = [...picked.keys()]
  const busy = set.isPending || run.isPending
  async function include() {
    let saved: Awaited<ReturnType<typeof set.mutateAsync>>
    try {
      saved = await set.mutateAsync({ ids, scan: 'on' })
    } catch { return } // the footer shows the refusal
    const checkable = [...picked.values()].filter((d) => d.ip && d.ip !== '—').map((d) => d.id).slice(0, MAX_CHECK)
    let checking = 0
    let refused = ''
    if (now && checkable.length) {
      try { await run.mutateAsync({ targets: checkable }); checking = checkable.length } catch (e) {
        refused = t('addScan.checkFailed', { reason: errorText(e) }) // the window checks them
      }
    }
    const first = now ? (checking ? t('policyDevices.checking', { count: checking }) : [refused, t('addScan.window')].filter(Boolean).join(' ')) : ''
    say.toast(saved.outcome, { said: [t('policyDevices.addedCount', { count: ids.length }), first].filter(Boolean).join(' ') })
    onClose()
  }
  return (
    <Dialog open onOpenChange={(v) => { if (!v && !busy) onClose() }}>
      <DialogContent wide title={t('policyDevices.addTitle')} description={t('policyDevices.addBody')}>
        <div className="grid gap-3">
          <Field htmlFor={`${id}-q`} label={t('policyDevices.search')}>
            <Input id={`${id}-q`} type="search" value={text} onChange={(e) => setText(e.target.value)} placeholder={t('policyDevices.searchHint')} maxLength={80} />
          </Field>
          {found.isError ? <Notice tone="danger" role="alert" className="mb-0" title={errorText(found.error)} /> : null}
          <ul className="grid max-h-72 gap-1 overflow-y-auto rounded-md border border-rule p-2" aria-label={t('policyDevices.results')}>
            {!found.data ? <li className="text-meta text-muted">{t('common:loading')}</li>
              : rows.length ? rows.map((d) => (
                <li key={d.id} className="flex items-center gap-2">
                  <Checkbox id={`${id}-${d.id}`} checked={picked.has(d.id)} onCheckedChange={(v) => toggle(d, v === true)} />
                  <Label htmlFor={`${id}-${d.id}`} className="flex flex-wrap items-baseline gap-x-2 font-normal">
                    <span>{nameOfRow(d)}</span>
                    <span className="text-meta text-muted tabular-nums">{d.ip && d.ip !== '—' ? d.ip : t('policyDevices.noIp')}</span>
                    {d.scan_scope ? <span className="text-caption text-faint">{t(`deviceScan.reason.${d.scan_scope.reason}`, { cidr: d.scan_scope.inside_cidr ?? '' })}</span> : null}
                  </Label>
                </li>
              )) : <li className="text-meta text-muted">{t('policyDevices.noMatch')}</li>}
          </ul>
          <div className="flex items-start gap-3">
            <Checkbox id={`${id}-now`} className="mt-0.5" checked={now} onCheckedChange={(v) => setNow(v === true)} />
            <Label htmlFor={`${id}-now`} className="font-normal">{t('policyDevices.scanNow')}</Label>
          </div>
          {now && ids.length > MAX_CHECK ? <p className="text-meta text-muted">{t('policyDevices.firstOnly', { max: MAX_CHECK })}</p> : null}
          <DialogFooter error={[set, run]}>
            <Button onClick={onClose} disabled={busy}>{t('common:cancel')}</Button>
            <Button variant="primary" disabled={!ids.length} busy={busy} busyLabel={t('common:busy.adding')} onClick={() => void include()}>
              {ids.length ? t('policyDevices.include', { count: ids.length }) : t('policyDevices.includeNone')}
            </Button>
          </DialogFooter>
        </div>
      </DialogContent>
    </Dialog>
  )
}
