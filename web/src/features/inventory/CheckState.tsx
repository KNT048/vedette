// Where a device's check stands on its page (findings DeviceCheck: checking, checked, can't check, waiting for data). A device never
// checked, or that cannot be checked, must never read like a clean one: the badge says it, the Findings tab's empty state says why, and
// a device Vedette cannot check gets one card with the next step that fits it (as Qualys and Defender pair each "not assessed" status
// with what to do: a version, SNMP, the agent, a scan now), and a light "Don't ask" that hides the marker and keeps matching.
import { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { useQueryClient } from '@tanstack/react-query'
import { toast } from 'sonner'
import { BellOff, CircleDashed, Clock, Hourglass, LoaderCircle, Pencil, Plus } from 'lucide-react'
import { Notice } from '@/components/common/PageHeader'
import { EmptyState } from '@/components/common/States'
import { Slot } from '@/components/common/Slot'
import { Button } from '@/components/ui/button'
import { categoryOf } from '@/lib/deviceTypes'
import { errorText } from '@/lib/errorText'
import { fmtDateTime, fmtRelative } from '@/lib/format'
import { useCan } from '@/lib/session'
import { useCheckMute } from '@/features/findings/api'
import { OPEN_FINDING_STATUSES } from '@/lib/statusCodes'
import { appliedSourceWords } from './AppliedLine'
import { OsDialog } from './IdentityEdit'
import { useIdentityOutcome } from './identityOutcome'
import { declaredSoftwareOnly, hasSourcesCard } from './nameOf'
import { badgeOfRisk, type DeviceBadgeValue, type DeviceCheckValue } from './RiskMarker'
import { VersionDialog } from './VersionDialog'
import type { AppliedValue, DeviceDetail, DeviceRisk, SoftwareLine } from './types'

type Check = NonNullable<DeviceCheckValue>

/**
 * The device page's badge, in the one order of the box (DeviceStatusOf): its findings (never hidden), else checking, else possible,
 * else can't check (unless a person hid it), else none. `summary` is the findings summary the page reads live (findings or possible);
 * until it is in, the badge the device read carried (`risk`) stands.
 */
export function pageBadge(summary: DeviceBadgeValue | undefined, risk: DeviceRisk | null, check: DeviceCheckValue): DeviceBadgeValue {
  if (summary === undefined) return badgeOfRisk(risk)
  if (summary && (OPEN_FINDING_STATUSES as readonly string[]).includes(summary.code)) return summary
  if (check?.state === 'checking' || check?.state === 'waiting_data') return { code: 'checking', count: 0 }
  if (summary) return summary
  return check?.state === 'cannot_check' && !check.muted ? { code: 'cannot_check', count: 0 } : null
}

/** The ways a device gets checked, by what it is (a phone or a TV has none, only "Don't ask"): its version typed, SNMP
 *  (network gear, printers, cameras, storage, building systems), the agent (computers and servers), a scan now (anything but phones). */
export type Way = 'version' | 'snmp' | 'agent' | 'scan'
export function waysOf(a: DeviceDetail['asset'], reason: Check['reason']): Way[] {
  const cat = categoryOf(a.kind)
  if (cat === 'mobile') return reason === 'version_unknown' ? ['version'] : []
  const ways: Way[] = ['version']
  if (['network', 'security', 'wireless', 'printer', 'video', 'storage', 'telephony', 'ot'].includes(cat) && hasSourcesCard(a)) ways.push('snmp')
  if (cat === 'computer' || cat === 'server' || cat === 'unknown') ways.push('agent')
  if (a.ip && !declaredSoftwareOnly(a)) ways.push('scan')
  return ways
}

/** What "Type the version" opens: the line that has no version (its version dialog), the OS a source read with a version (the OS
 *  dialog, filled in with that reading: a person still confirms it, so a guess never becomes a person's fact by one click), the OS without a version, else the software form (searched for
 *  the maker and model). */
export type VersionTarget = { kind: 'line'; sw: SoftwareLine } | { kind: 'os'; reading?: AppliedValue } | { kind: 'add'; seed: string }
const hasVersion = (s: string) => /\d/.test(s)
export function versionTarget(d: DeviceDetail): VersionTarget {
  const a = d.asset
  const line = a.software.find((s) => !s.not_installed && !hasVersion(s.version ?? '') && s.can_correct !== false)
  if (line) return { kind: 'line', sw: line }
  const reading = d.applied?.os
  // a reading the same as the OS the device already shows adds nothing a person could confirm
  const same = (x: string, y: string | undefined) => !!y && x.trim().toLowerCase() === y.trim().toLowerCase()
  if (reading && hasVersion(reading.value) && !same(reading.value, a.os?.value)) return { kind: 'os', reading }
  if (a.os && a.os.basis !== 'guess' && !hasVersion(a.os.value)) return { kind: 'os' }
  const vendor = d.applied?.vendor?.value ?? a.vendor?.value ?? ''
  const model = d.applied?.model?.value ?? a.model?.value ?? ''
  return { kind: 'add', seed: [vendor, model].filter(Boolean).join(' ') }
}

/** What is known of the device, from the same values its page shows (the About rail's model, the Software tab's line, the OS): never a
 *  claim of what it is. `unconfirmed`: the value is one a source applied (INV-67), said so beside it. */
const knownAs = (d: DeviceDetail): { what: string; unconfirmed: boolean } => {
  const a = d.asset
  // the page shows an applied value in place of the field (About: "· from its …, not confirmed"): so does this line
  const model = d.applied?.model?.value ?? a.model?.value
  const vendor = d.applied?.vendor?.value ?? a.vendor?.value
  const withVendor = !!vendor && !!model && !model.toLowerCase().startsWith(vendor.toLowerCase())
  if (model) return { what: withVendor ? `${vendor} ${model}` : model, unconfirmed: !!d.applied?.model || (withVendor && !!d.applied?.vendor) }
  const line = a.software.find((s) => !s.not_installed)?.display
  if (line) return { what: line, unconfirmed: false }
  return { what: a.os?.value ?? d.applied?.os?.value ?? '', unconfirmed: !a.os && !!d.applied?.os }
}

/** When a check ends (checking → anything else) the device's findings and Home are read again: what the match found shows at once. */
export function useCheckEnded(check: DeviceCheckValue) {
  const qc = useQueryClient()
  const was = useRef(check?.state)
  useEffect(() => {
    // the end of a check, or of the wait for the first data load: what the match found shows at once
    if ((was.current === 'checking' || was.current === 'waiting_data') && check && check.state !== was.current) void qc.invalidateQueries({ queryKey: ['findings'] })
    was.current = check?.state
  }, [check, qc])
}

/** "checked 3 minutes ago" for the page's summary line, the exact time on hover; nothing until the device was checked clean or with findings. */
export function CheckedWhen({ check }: { check: DeviceCheckValue }) {
  const { t } = useTranslation('inventory')
  if (check?.state !== 'checked' || !check.checked_at) return null
  return <span title={fmtDateTime(check.checked_at)} data-testid="checked-when">{t('check.checkedAgo', { when: fmtRelative(check.checked_at) })}</span>
}

/** The Findings tab when the device has no open finding, by its check state: only a checked device says "No open findings". */
export function NoFindings({ check, fallback }: { check: DeviceCheckValue; fallback: React.ReactNode }) {
  const { t } = useTranslation('inventory')
  // a late check: the card above says it; here only that there is no result yet
  if (check?.state === 'checking' && check.late) return <EmptyState icon={Clock} title={t('check.lateTitle')} />
  if (check?.state === 'checking') {
    return (
      <div data-testid="check-progress">
        <EmptyState icon={LoaderCircle} title={t('check.runningTitle')}>
          {t('check.runningBody')}
          {/* progress without a promise of time (the match queue can be busy): a bar that moves while the check runs */}
          <span aria-hidden className="skeleton mx-auto mt-3 block h-1 w-40 rounded-full" />
        </EmptyState>
      </div>
    )
  }
  if (check?.state === 'waiting_data') return <EmptyState icon={Hourglass} title={t('check.waitingTitle')}>{t('check.waitingBody')}</EmptyState>
  if (check?.state === 'cannot_check') return <EmptyState icon={CircleDashed} title={t('check.noneTitle')}>{check.muted ? null : t('check.noneBody')}</EmptyState>
  return <>{fallback}</>
}

/**
 * The card under the page header for a device Vedette cannot check yet (amber: its version is unknown; grey: nothing says what runs
 * there), a hidden one (one quiet line, Show again), and a check that is late. One card, short words, the actions that fit the device;
 * nothing for a device that is checking (its badge and the Findings tab say it), checked, the box, a device not added, findings off.
 */
export function CheckCard({ d, name, onAdd }: { d: DeviceDetail; name: string; onAdd: (seed: string | undefined, firmware: boolean) => void }) {
  const { t } = useTranslation('inventory')
  const a = d.asset
  const c = d.check
  const can = useCan('operator')
  const out = useIdentityOutcome({ id: a.id, name })
  const [editing, setEditing] = useState<VersionTarget | null>(null)
  return (
    <>
      <CardBody d={d} onAdd={onAdd} onEdit={setEditing} />
      {/* always there, so a screen reader hears where the check stands when it changes (the card and the progress come and go) */}
      <p role="status" className="sr-only" data-testid="check-status">
        {!c ? '' : c.state === 'checking' ? t(c.late ? 'check.lateMark' : 'check.runningTitle') : c.state === 'waiting_data' ? t('check.waitingTitle')
          : c.state === 'checked' ? (c.checked_at ? t('check.checkedAgo', { when: fmtRelative(c.checked_at) }) : t('check.checked'))
          : t(c.muted ? 'check.mutedNotice' : c.reason === 'version_unknown' ? 'check.versionTitle' : 'check.nothingTitle')}
      </p>
      {/* outside the card: a saved version makes the device checking, the card goes, and the dialog stays to say what came of it */}
      {editing?.kind === 'line' ? <VersionDialog sw={editing.sw} assetId={a.id} deviceName={name} onClose={() => setEditing(null)} /> : null}
      {can ? <OsDialog d={d} out={out} suggested={editing?.kind === 'os' ? editing.reading?.value : undefined} open={editing?.kind === 'os'} onOpenChange={(v) => { if (!v) setEditing(null) }} /> : null}
    </>
  )
}

function CardBody({ d, onAdd, onEdit }: { d: DeviceDetail; onAdd: (seed: string | undefined, firmware: boolean) => void; onEdit: (v: VersionTarget) => void }) {
  const { t } = useTranslation('inventory')
  const check = d.check
  const a = d.asset
  const can = useCan('operator')
  const needRole = can ? undefined : t('common:needRole', { role: t('common:role.operator') })
  const mute = useCheckMute(a.id)
  if (!check) return null
  if (check.state === 'checking' && check.late) {
    return (
      <Notice tone="warn" role="note" data-testid="check-card" title={t('check.lateNotice')}>
        {check.checked_at ? t('check.lateLast', { when: fmtRelative(check.checked_at) }) : t('check.lateNever')}
      </Notice>
    )
  }
  if (check.state !== 'cannot_check') return null
  const setMuted = (muted: boolean) => mute.mutate(muted, {
    onSuccess: () => {
      if (muted) toast.success(t('check.mutedDone'), { description: t('check.mutedDoneBody'), action: { label: t('applied.undo'), onClick: () => mute.mutate(false) } })
      else toast.success(t('check.unmutedDone'))
    },
    onError: (e) => toast.error(errorText(e)),
  })
  if (check.muted) {
    return (
      <Notice tone="off" role="note" data-testid="check-card" title={t('check.mutedNotice')}
        actions={<Button size="sm" variant="ghost" disabled={!can} title={needRole} busy={mute.isPending} busyLabel={t('common:busy.saving')} onClick={() => setMuted(false)}>{t('check.unmute')}</Button>}>
        {t('check.mutedNoticeBody')}
      </Notice>
    )
  }
  const versionKnown = check.reason === 'version_unknown'
  const ways = waysOf(a, check.reason)
  const target = versionTarget(d)
  const reading = target.kind === 'os' ? target.reading : undefined
  const ports = a.services.length
  const open = () => {
    if (target.kind === 'add') onAdd(target.seed || undefined, versionKnown)
    else onEdit(target)
  }
  const known = knownAs(d)
  const what = known.unconfirmed ? t('check.unconfirmed', { what: known.what }) : known.what
  const body = versionKnown ? (known.what ? t('check.versionBody', { what }) : t('check.versionBodyBare')) : t(`check.nothingBody.${bodyKey(a)}`)
  const tried = ports ? t('check.tried', { count: ports }) : ''
  return (
    <Notice tone={versionKnown ? 'warn' : 'off'} role="note" data-testid="check-card"
      title={versionKnown ? t('check.versionTitle') : t('check.nothingTitle')} info={t('check.info')}
      actions={<>
        {ways.includes('version') ? (
          <Button size="sm" variant={versionKnown ? 'primary' : 'secondary'} disabled={!can} title={needRole} onClick={open}>
            {target.kind === 'add' ? <Plus /> : <Pencil />}
            {reading ? t('check.confirmVersion') : target.kind === 'add' && !versionKnown ? t('check.addSoftware') : target.kind === 'add' ? t('check.addFirmware') : t('check.typeVersion')}
          </Button>
        ) : null}
        {ways.includes('scan') ? <Slot name="device.checkNow" props={{ assetId: a.id, asset: a }} /> : null}
        <Button size="sm" variant="ghost" disabled={!can} title={needRole ?? t('check.muteTitle')} busy={mute.isPending} busyLabel={t('common:busy.saving')} onClick={() => setMuted(true)}><BellOff />{t('check.mute')}</Button>
      </>}>
      <p>{body}{tried ? ` ${tried}` : ''}</p>
      {reading ? (
        <p className="mt-1" data-testid="check-reading">
          {t(reading.source === 'ai' ? 'check.readingAi' : 'check.reading', { value: reading.value, source: appliedSourceWords(t, reading) })}
        </p>
      ) : null}
      {ways.includes('snmp') || ways.includes('agent') ? (
        <p className="mt-1">
          {ways.includes('snmp') ? <>{t('check.waySnmp')} <Link to="?tab=checks#sources" className="link">{t('check.waySnmpLink')}</Link>{ways.includes('agent') ? ' ' : ''}</> : null}
          {ways.includes('agent') ? <>{t('check.wayAgent')} <Link to="/devices/setup?tab=agents" className="link">{t('check.wayAgentLink')}</Link></> : null}
        </p>
      ) : null}
    </Notice>
  )
}

/** The grey card's one line, by what the device is: what would tell Vedette what runs there. */
function bodyKey(a: DeviceDetail['asset']): 'mobile' | 'computer' | 'gear' | 'other' {
  const cat = categoryOf(a.kind)
  if (cat === 'mobile') return 'mobile'
  if (cat === 'computer' || cat === 'server') return 'computer'
  if (['network', 'security', 'wireless', 'printer', 'video', 'storage', 'telephony', 'ot'].includes(cat)) return 'gear'
  return 'other'
}
