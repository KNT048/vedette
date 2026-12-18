// A device's badge, wherever a device is named: its most urgent open status with a count ("2 exploited", "3 to update · none exploited"),
// else "Checking", else "Needs your input", else "Version unknown" / "Not checked" (it cannot be checked yet), else nothing (like
// Defender's device exposure level, Tenable's asset exposure and runZero's risk column). Words and an icon, not colour only. The badge
// is a link: to the device's Findings tab filtered to that status, to its questions, or to the device itself for a check state.
// Where the row carries its check state (the Devices list, the device page) a clean device shows that it was checked, so a device never
// checked never reads clean (Tenable's Assessed vs Discovered only, Rapid7's assessed_for_vulnerabilities).
import { Link, useLocation } from 'react-router'
import { useTranslation } from 'react-i18next'
import { CircleAlert, CircleCheck, CircleDashed, Clock, LoaderCircle } from 'lucide-react'
import { StatusBadge, type CheckDetail } from '@/components/common/status'
import { fmtDateTime, fmtRelative } from '@/lib/format'
import { DEVICE_STATUSES, type DeviceStatusCode } from '@/lib/statusCodes'
import { cn } from '@/lib/utils'
import type { DeviceRisk, DeviceRow } from './types'

/** A device's badge: the code and its count, or null for none. */
export type DeviceBadgeValue = { code: DeviceStatusCode; count: number; older_build?: number } | null
type ServerCheck = NonNullable<DeviceRow['check']>
/** A device's check state (findings DeviceCheck), null where it has none (the box, a device not added, findings off). The device page
 *  reads a version_unknown device whose every line has a version as not_matched (pageCheck): the version is known, the product is not. */
export type DeviceCheckValue = (Omit<ServerCheck, 'reason'> & { reason: ServerCheck['reason'] | 'not_matched' }) | null

/** The codes that say where a check stands rather than what was found: their badge leads to the device itself. */
const CHECK_CODES: readonly DeviceStatusCode[] = ['checking', 'cannot_check']

/** Where a device's badge leads: the device's Findings tab filtered to that status; its possible findings for "N possible"; the device
 *  itself (its check card) for checking and cannot_check. */
export function deviceFindingsLink(device: string, code?: DeviceStatusCode): string {
  const d = encodeURIComponent(device)
  if (code === 'possible') return `/devices/${d}?tab=possible`
  if (code && CHECK_CODES.includes(code)) return `/devices/${d}`
  return code ? `/devices/${d}?tab=findings&status=${code}` : `/devices/${d}?tab=findings`
}

/** The badge the device lists carry (findings' device status). */
export const badgeOfRisk = (risk: DeviceRisk | null | undefined): DeviceBadgeValue => (!risk ? null : { code: risk.code, count: risk.count })

/** What a checking or cannot_check badge says, from the check state: waiting for the data, version unknown, nothing known. */
export const checkDetail = (check: DeviceCheckValue | undefined): CheckDetail | null =>
  check?.state === 'waiting_data' ? 'waiting_data' : check?.state === 'checking' && check.late ? 'late' : check?.state === 'cannot_check' ? check.reason : null
/** The device is being matched again while its badge shows what was found: a small spinner beside that badge. */
const rechecking = (badge: DeviceBadgeValue, check: DeviceCheckValue | undefined) =>
  !!badge && badge.code !== 'checking' && (check?.state === 'checking' || check?.state === 'waiting_data')

/** The small spinner beside a findings badge while the device is checked again (the badge keeps what was found); a clock when that
 *  check is late, never an endless spinner. */
function RecheckDot({ late }: { late: boolean }) {
  const { t } = useTranslation('inventory')
  if (late) {
    return (
      <span className="inline-flex items-center text-warn" title={t('check.lateMark')} data-testid="recheck-late">
        <Clock aria-hidden className="size-3.5" /><span className="sr-only">{t('check.lateMark')}</span>
      </span>
    )
  }
  return (
    <span className="inline-flex items-center text-faint" title={t('check.rechecking')} data-testid="rechecking">
      <LoaderCircle aria-hidden className="size-3.5 motion-safe:animate-spin" />
      <span className="sr-only">{t('check.rechecking')}</span>
    </span>
  )
}

/** A small mark beside another badge: the device cannot be checked yet (amber: its version is unknown; grey: nothing known). */
function CannotCheckDot({ detail }: { detail: CheckDetail | null }) {
  const { t } = useTranslation()
  const words = t(`deviceStatus.detail.${detail === 'nothing_known' || detail === 'not_matched' ? detail : 'version_unknown'}`)
  const Icon = detail === 'nothing_known' ? CircleDashed : CircleAlert
  return (
    <span className={cn('inline-flex items-center', detail === 'nothing_known' ? 'text-faint' : 'text-warn')} title={words} data-testid="cannot-check-mark">
      <Icon aria-hidden className="size-3.5" /><span className="sr-only">{words}</span>
    </span>
  )
}

/** The badge of device `id`, a link to its findings with that status; nothing for a clean device. `label` is the link's name for
 *  screen readers and on hover; it starts with the words shown (WCAG 2.5.3). The count is the device's open findings at that status
 *  (one CVE on two software lines is two), the unit of the findings lists' chips. `check`: the device's check state, when the page has
 *  it: it words a check badge and adds the spinner while a device with findings is checked again. */
export function DeviceBadge({ id, badge, label, className, check, ...rest }: { id: string; badge: DeviceBadgeValue; label?: string; className?: string; check?: DeviceCheckValue; 'data-risk'?: string }) {
  const here = useLocation()
  if (!badge) return null
  const count = badge.count
  const detail = checkDetail(check)
  const chip = <StatusBadge code={badge.code} count={count} older={badge.older_build} detail={detail} />
  // the badge says what was found (maybe affected, older build only) while the device cannot be checked: a small mark says that too,
  // so it never reads as checked (the "Can't check" filter holds it)
  const dot = rechecking(badge, check) ? <RecheckDot late={!!check?.late} />
    : badge.code !== 'cannot_check' && check?.state === 'cannot_check' && !check.muted ? <CannotCheckDot detail={checkDetail(check)} /> : null
  const to = deviceFindingsLink(id, badge.code)
  // already showing what it leads to (the device's Findings tab with that status, or the device itself): the badge, not a link to this page
  const at = new URL(to, 'http://x')
  const params = new URLSearchParams(here.search)
  const same = at.pathname === here.pathname && (CHECK_CODES.includes(badge.code)
    || (at.searchParams.get('tab') === params.get('tab') && at.searchParams.get('status') === params.get('status')))
  if (same) return <span title={label} className={cn('inline-flex items-center gap-1.5', className)} {...rest}>{chip}{dot}</span>
  return (
    <span className={cn('inline-flex items-center gap-1.5', className)}>
      <Link to={to} aria-label={label} title={label} onClick={(e) => e.stopPropagation()} {...rest}
        className="inline-flex w-fit shrink-0 rounded-sm focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent">
        {chip}
      </Link>
      {dot}
    </span>
  )
}

/** The badge of device `id` from its risk marker, or nothing when `risk` is null (a clean device). `check`: its check state, where the
 *  row has it (the Devices list): a clean device then says it was checked, a hidden can't-check marker says "Not checked" quietly. */
export function RiskMarker({ id, risk, check, className }: { id: string; risk: DeviceRisk | null | undefined; check?: DeviceCheckValue; className?: string }) {
  const { t } = useTranslation('inventory')
  if (!risk) return check ? <QuietCheck check={check} className={className} /> : null
  return <DeviceBadge id={id} badge={badgeOfRisk(risk)} check={check} label={`${riskWord(t, risk, check)}: ${riskDescription(t, risk)}`} data-risk={risk.code} className={className} />
}

/** A device with no badge, by its check state: checked (a green tick, when on hover), or a can't-check marker a person hid (quiet
 *  words). Nothing for any other state. */
function QuietCheck({ check, className }: { check: NonNullable<DeviceCheckValue>; className?: string }) {
  const { t } = useTranslation('inventory')
  if (check.state === 'checked') {
    const when = check.checked_at ? t('check.checkedAgo', { when: fmtRelative(check.checked_at) }) : t('check.checked')
    return (
      <span className={cn('inline-flex items-center gap-1 whitespace-nowrap text-meta text-ok', className)} title={check.checked_at ? `${when} (${fmtDateTime(check.checked_at)})` : when} data-risk="checked">
        <CircleCheck aria-hidden className="size-4" />{t('check.checked')}<span className="sr-only">{check.checked_at ? `, ${fmtRelative(check.checked_at)}` : ''}</span>
      </span>
    )
  }
  if (check.state === 'cannot_check' && check.muted) {
    return <span className={cn('text-meta text-faint', className)} title={t('check.mutedTitle')} data-risk="muted">{t('check.mutedWord')}</span>
  }
  return null
}

type T = ReturnType<typeof useTranslation>['t']
/** The marker's short text: "2 exploited", "3 to update · none exploited", "Version unknown"; '' when clean (for a <select> option: append it). */
export const riskWord = (t: T, risk: DeviceRisk | null | undefined, check?: DeviceCheckValue) => {
  if (!risk) return ''
  const detail = risk.code === 'checking' || risk.code === 'cannot_check' ? checkDetail(check) : null
  const usable = detail && (risk.code === 'checking' ? detail === 'waiting_data' || detail === 'late' : detail === 'version_unknown' || detail === 'nothing_known' || detail === 'not_matched')
  return usable ? t(`common:deviceStatus.detail.${detail}`) : t(`common:deviceStatus.${risk.code}`, { count: risk.count })
}
/** What the marker says to a screen reader and on hover, and where it leads. */
export const riskDescription = (t: T, risk: DeviceRisk) =>
  risk.code === 'possible' ? t('inventory:risk.inputAria') : CHECK_CODES.includes(risk.code) ? t('inventory:risk.checkAria') : t('inventory:risk.findingsAria')

/** Sort key: the most urgent status first, then the most CVEs at it; none last. */
export const riskRank = (risk: DeviceRisk | null | undefined) =>
  !risk ? 0 : (DEVICE_STATUSES.length - DEVICE_STATUSES.indexOf(risk.code)) * 1_000_000 + risk.count
