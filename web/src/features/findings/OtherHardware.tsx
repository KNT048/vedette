// A finding whose CVE the vendor's own record lists only on other hardware than the model the device states (Juniper lists a Junos OS
// CVE for SRX Series; the switch states EX4200-48T). Vedette keeps it open and says why (`kept`) where the finding is read. When the
// device may be affected (shared hardware, NVD's rows) it says so and offers nothing more. When only the model keeps it open, or the
// CVE is exploited, it offers a person's way out: "Not relevant", the evidence prefilled as its note. The finding's page and drawer
// carry the sentence and act on that finding; a row of a list carries a short tag; a device's list offers the findings a stated model
// alone keeps open (unverified, same_series, nvd_unread) all at once, as GitHub's and Snyk's alerts are dismissed with one reason for
// every alert it fits, and never one exploited or under attack here (the box leaves out any that became so before it writes). The
// others are decided one finding at a time. A person's handling, never a proof.
import { useRef, useState, type ComponentProps } from 'react'
import { useTranslation } from 'react-i18next'
import type { TFunction } from 'i18next'
import { ChevronDown, CircuitBoard } from 'lucide-react'
import { Notice } from '@/components/common/PageHeader'
import { ListActions } from '@/components/common/ListTable'
import { Tag } from '@/components/common/Tag'
import { Button } from '@/components/ui/button'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { useCan } from '@/lib/session'
import { HandleDialog, type HandleRow } from './HandleDialog'
import type { CveRow, DeviceRef, OtherHardware, StatusCode } from './types'

/** What a list hands to its one Close dialog. */
export type Handling = Omit<ComponentProps<typeof HandleDialog>, 'onClose'>
type Kept = OtherHardware['kept']

/** Only the stated model keeps it open: offered "Not relevant" one at a time and in bulk. */
const BULK: readonly Kept[] = ['unverified', 'same_series', 'nvd_unread']
/** Offered "Not relevant" one finding at a time only (an exploitation signal, a model built on another line's hardware). */
const ONE: readonly Kept[] = ['exploited', 'exploit_signal', 'hybrid_model']
/** A person is asked to rule it out; the device may be affected otherwise (shared_hardware, nvd_may_cover): no offer to close. */
const invites = (k: Kept) => BULK.includes(k) || ONE.includes(k)
// exploited or under attack here, or a public exploit since the note was written: decided one at a time, never in bulk
const exploitedHere = (s: StatusCode) => s === 'under_attack' || s === 'exploited' || s === 'public_exploit'

/** How many hardware names a sentence names before "and N more". */
const NAMED = 5
/** The longest note the box takes (POST /findings/handle). */
const NOTE_MAX = 500
/** The longest hardware name a row's tag shows in full. */
const TAG_NAME = 28

/** The hardware in a sentence: "SRX Series", "SRX Series and MX Series", "A, B, C, D, E, and 3 more". */
function named(t: TFunction, names: readonly string[]) {
  const shown = names.length > NAMED + 1 ? [...names.slice(0, NAMED), t('otherHardware.more', { count: names.length - NAMED })] : [...names]
  return new Intl.ListFormat('en', { type: 'conjunction' }).format(shown)
}

const vendorOf = (t: TFunction, hw: OtherHardware) => hw.vendor || t('otherHardware.vendor')

/** The note "Not relevant" opens with: what the vendor lists and the device's model, for one finding or several of one device (the
 *  hardware of them all). The person may edit it; it never passes the box's limit. */
function hardwareNote(t: TFunction, rows: readonly { cve: string; other_hardware: OtherHardware | null }[]): string {
  const hws = rows.flatMap((r) => (r.other_hardware ? [{ cve: r.cve, hw: r.other_hardware }] : []))
  const first = hws[0]
  if (!first) return ''
  const vendor = hws.find((x) => x.hw.vendor)?.hw.vendor || t('otherHardware.vendor')
  const listed = named(t, [...new Set(hws.flatMap((x) => x.hw.listed))])
  const text = new Set(hws.map((x) => x.cve)).size === 1
    ? t('otherHardware.note', { vendor, cve: first.cve, listed, model: first.hw.model })
    : t('otherHardware.noteMany', { vendor, listed, model: first.hw.model })
  return text.length <= NOTE_MAX ? text : `${text.slice(0, NOTE_MAX - 1)}…`
}

/** A list's rows a person is asked to rule out on the model; `offered`: those marked at once (a model-only reason, and neither exploited
 *  nor under attack here, whatever the reason says); `single`: the others, decided one finding at a time. */
function hardwareRows(rows: readonly CveRow[]) {
  const invited = rows.filter((r) => r.other_hardware && invites(r.other_hardware.kept))
  const offered = invited.filter((r) => BULK.includes(r.other_hardware!.kept) && !exploitedHere(r.status))
  return { invited, offered, single: invited.length - offered.length }
}

/** The Close dialog that marks a device's offered rows not relevant at once, the evidence as its note; null when none is offered. */
function useBulk() {
  const { t } = useTranslation('findings')
  return (device: DeviceRef, rows: readonly CveRow[]): Handling | null => {
    const { offered } = hardwareRows(rows)
    if (!offered.length) return null
    const toRow = (r: CveRow): HandleRow => ({ id: r.id, cve: r.cve, severity: r.severity, status: r.status })
    return { device, rows: offered.map(toRow), resolutions: ['not_relevant'], note: hardwareNote(t, offered), title: t('otherHardware.bulkTitle'), excludeExploited: true }
  }
}

/** The finding's page and drawer: what the vendor lists, the model the device states and why Vedette keeps the finding open (the
 *  longer why behind the ⓘ), with "Not relevant…" for this one finding unless the device may be affected. */
export function OtherHardwareNotice({ hw, cve, findingId, device, className }: { hw: OtherHardware; cve: string; findingId: string; device: DeviceRef; className?: string }) {
  const { t } = useTranslation('findings')
  const can = useCan('operator')
  const [open, setOpen] = useState(false)
  const opener = useRef<HTMLButtonElement>(null)
  const ask = invites(hw.kept)
  return (
    <>
      <Notice tone="warn" role="note" data-testid="other-hardware" className={className}
        title={t('otherHardware.title', { vendor: vendorOf(t, hw), cve, listed: named(t, hw.listed) })}
        info={[t(`otherHardware.why.${hw.kept}`), ask ? t('otherHardware.why.yours') : ''].filter(Boolean).join(' ')}
        actions={ask ? (
          <Button ref={opener} size="sm" disabled={!can} title={can ? undefined : t('common:needRole', { role: t('common:role.operator') })}
            aria-label={t('otherHardware.buttonOf', { cve, device: device.name })} onClick={() => setOpen(true)}>{t('otherHardware.button')}</Button>
        ) : null}>
        {[t(`otherHardware.kept.${hw.kept}`, { model: hw.model }), ask ? t('otherHardware.ask') : ''].filter(Boolean).join(' ')}
      </Notice>
      {open ? (
        <HandleDialog decide resolutions={['not_relevant']} title={t('otherHardware.dialogTitle', { cve })} submit={t('otherHardware.submit')} device={device}
          note={hardwareNote(t, [{ cve, other_hardware: hw }])} rows={[{ id: findingId, cve }]} onClose={() => { setOpen(false); opener.current?.focus() }} />
      ) : null}
    </>
  )
}

/** A row of a list a person is asked to rule out: "Listed only for SRX Series +2", the whole sentence on hover. None on a row the
 *  device may be affected by: the tag would read as an invitation to close it. */
export function OtherHardwareTag({ hw, cve }: { hw: OtherHardware; cve: string }) {
  const { t } = useTranslation('findings')
  if (!invites(hw.kept)) return null
  const first = hw.listed[0] ?? ''
  const name = first.length > TAG_NAME ? `${first.slice(0, TAG_NAME - 1)}…` : first
  return (
    <span data-testid="other-hardware-tag" className="inline-flex">
      <Tag icon={CircuitBoard} title={t('otherHardware.tagTitle', { vendor: vendorOf(t, hw), cve, listed: named(t, hw.listed), model: hw.model })}>
        {t('otherHardware.tag', { hardware: name })}
        {hw.listed.length > 1 ? <span className="tabular-nums text-faint">+{hw.listed.length - 1}</span> : null}
      </Tag>
    </span>
  )
}

/** The device's own list (its page): how many of its CVEs the vendor lists only on other hardware and only a person rules out, the
 *  model it states, "Mark N not relevant…" for those offered at once and how many wait to be decided one at a time, whatever the list's
 *  filter shows (`rows`: every open finding of the device). */
export function OtherHardwareDevice({ device, rows, onHandle }: { device: DeviceRef; rows: readonly CveRow[]; onHandle: (h: Handling) => void }) {
  const { t } = useTranslation('findings')
  const can = useCan('operator')
  const bulk = useBulk()
  const { invited, offered, single } = hardwareRows(rows)
  const first = invited[0]?.other_hardware
  if (!first) return null
  const handling = bulk(device, rows)
  const body = [
    t('otherHardware.deviceStates', { model: first.model }),
    t('otherHardware.deviceAsk', { count: invited.length }),
    single ? t('otherHardware.oneByOne', { count: single }) : '',
  ].filter(Boolean).join(' ')
  return (
    <Notice tone="warn" role="note" data-testid="other-hardware-device" className="mb-0"
      title={t('otherHardware.deviceTitle', { vendor: vendorOf(t, first), count: new Set(invited.map((r) => r.cve)).size })}
      actions={handling && offered.length ? (
        <Button size="sm" disabled={!can} title={can ? undefined : t('common:needRole', { role: t('common:role.operator') })}
          aria-label={t('otherHardware.bulkOf', { count: offered.length, device: device.name })} onClick={() => onHandle(handling)}>{t('otherHardware.bulk', { count: offered.length })}</Button>
      ) : null}>
      {body}
    </Notice>
  )
}

/** The actions line of a group of rows (a device's findings, a fix's on its devices): how many the vendor lists only on other
 *  hardware and only a person rules out, "Mark N not relevant…" for one device's offered rows (a menu of the devices when the fix is on
 *  several), and how many wait to be decided one at a time. Nothing when no row is so. `partial`: the fix's devices are not all
 *  loaded yet, so the counts are of the devices shown; `bar`: drawn as an actions line of its own. */
export function OtherHardwareLine({ groups, onHandle, partial = false, bar = false }: {
  groups: readonly { device: DeviceRef; rows: readonly CveRow[] }[]; onHandle: (h: Handling) => void; partial?: boolean; bar?: boolean
}) {
  const { t } = useTranslation('findings')
  const can = useCan('operator')
  const bulk = useBulk()
  const need = can ? undefined : t('common:needRole', { role: t('common:role.operator') })
  // one dialog acts on one device: a device on two lines of the fix is one entry
  const byDevice = new Map<string, { device: DeviceRef; rows: CveRow[] }>()
  for (const g of groups) {
    const cur = byDevice.get(g.device.id)
    if (cur) cur.rows.push(...g.rows); else byDevice.set(g.device.id, { device: g.device, rows: [...g.rows] })
  }
  const { invited, single } = hardwareRows([...byDevice.values()].flatMap((g) => g.rows))
  const first = invited[0]?.other_hardware
  if (!first) return null
  const offers = [...byDevice.values()].flatMap((g) => { const h = bulk(g.device, g.rows); return h ? [{ device: g.device, handling: h, n: h.rows.length }] : [] })
  const one = offers.length === 1 ? offers[0]! : null
  const n = one?.n ?? 0
  const line = (
    <>
      <span data-testid="other-hardware-line" className="inline-flex items-center gap-1.5" title={t('otherHardware.lineTitle', { vendor: vendorOf(t, first), model: first.model })}>
        <CircuitBoard aria-hidden className="size-3.5 shrink-0 text-faint" />{t(partial ? 'otherHardware.lineShown' : 'otherHardware.line', { count: invited.length })}
      </span>
      {one && n ? (
        <Button size="sm" disabled={!can} title={need} aria-label={t('otherHardware.bulkOf', { count: n, device: one.device.name })}
          onClick={() => onHandle(one.handling)}>{t('otherHardware.bulk', { count: n })}</Button>
      ) : offers.length > 1 ? (
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button size="sm" disabled={!can} title={need}>{t('otherHardware.bulkOn')}<ChevronDown aria-hidden /></Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="start" className="max-h-80 overflow-y-auto">
            {offers.map((o) => (
              <DropdownMenuItem key={o.device.id} aria-label={t('otherHardware.bulkOf', { count: o.n, device: o.device.name })} onSelect={() => onHandle(o.handling)}>
                <span className="min-w-0 flex-1 truncate">{o.device.name}</span>
                <span className="text-caption text-faint tabular-nums">{o.n}</span>
              </DropdownMenuItem>
            ))}
          </DropdownMenuContent>
        </DropdownMenu>
      ) : null}
      {single ? <span>{t('otherHardware.oneByOne', { count: single })}</span> : null}
    </>
  )
  return bar ? <ListActions className="border-t-0">{line}</ListActions> : line
}
