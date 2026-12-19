import type { MouseEvent } from 'react'
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { ArrowUpCircle, CircleAlert, CircleCheck, CircleDashed, CircleHelp, CircleMinus, CircleX, Clock, Code, Crosshair, Hourglass, LoaderCircle, ShieldCheck, Zap, type LucideIcon } from 'lucide-react'
import { fmtDate } from '@/lib/format'
import { cn } from '@/lib/utils'
import { DEVICE_STATUSES, type DeviceStatusCode, type FindingStatusCode } from '@/lib/statusCodes'
import { TAG_BASE, TAG_TONE } from '../Tag'
import { UNDER_ATTACK } from './Urgency'

/** A finding's status, or a device's badge (its most urgent open status, else "Maybe affected"). */
export type BadgeCode = FindingStatusCode | DeviceStatusCode

/**
 * One look per status, most urgent first, in the system's three registers: the crimson exploited marker (active attack is the same
 * marker filled), neutral tags for the other open layers and the closed statuses, and the ok and accent tones for a finding that is
 * handled or waits for a decision. Colour is never alone: each status has its own icon and words.
 */
const LOOK: Record<BadgeCode, { cls: string; Icon: LucideIcon }> = {
  under_attack: { cls: UNDER_ATTACK, Icon: Crosshair },
  exploited: { cls: TAG_TONE.danger, Icon: Crosshair },
  public_exploit: { cls: TAG_TONE.neutral, Icon: Code },
  critical_edge: { cls: TAG_TONE.neutral, Icon: Zap },
  update_recommended: { cls: 'text-faint ring-1 ring-inset ring-rule [&_svg]:text-faint', Icon: ArrowUpCircle },
  patched: { cls: TAG_TONE.ok, Icon: CircleCheck },
  mitigated: { cls: TAG_TONE.ok, Icon: ShieldCheck },
  accepted: { cls: TAG_TONE.neutral, Icon: Clock },
  not_relevant: { cls: TAG_TONE.neutral, Icon: CircleMinus },
  false_positive: { cls: TAG_TONE.neutral, Icon: CircleX },
  possible: { cls: TAG_TONE.accent, Icon: CircleHelp },
  checking: { cls: cn(TAG_TONE.neutral, '[&_svg]:motion-safe:animate-spin'), Icon: LoaderCircle },
  cannot_check: { cls: TAG_TONE.neutral, Icon: CircleHelp },
}

/** Why a device's checking or cannot_check badge says what it says (its check state, DeviceCheck): waiting_data is checking before the
 *  exploited list first loads, late a check waiting longer than two passes; version_unknown (amber `!`: a model, software or OS is known, only its version is missing) and
 *  nothing_known (grey: nothing says what runs there) split cannot_check; not_matched (amber: a version is known, but no entry of the data
 *  names the product) is the device page's reading of version_unknown when every line it runs has a version. Without it the badge keeps the plain words. */
export type CheckDetail = 'waiting_data' | 'late' | 'version_unknown' | 'nothing_known' | 'not_matched'
const DETAIL_LOOK: Record<CheckDetail, { cls: string; Icon: LucideIcon }> = {
  waiting_data: { cls: TAG_TONE.neutral, Icon: Hourglass },
  // a check that waits longer than two passes: still checking (the same code), said so, and no endless spinner
  late: { cls: TAG_TONE.warn, Icon: Clock },
  version_unknown: { cls: TAG_TONE.warn, Icon: CircleAlert },
  nothing_known: { cls: 'text-faint ring-1 ring-inset ring-rule [&_svg]:text-faint', Icon: CircleDashed },
  not_matched: { cls: TAG_TONE.warn, Icon: CircleAlert },
}
/** The detail that applies to a badge code (waiting_data to checking, the two reasons to cannot_check), else none. */
const detailOf = (code: BadgeCode, detail?: CheckDetail | null): CheckDetail | null =>
  !detail ? null : code === 'checking' ? (detail === 'waiting_data' || detail === 'late' ? detail : null)
    : code === 'cannot_check' && (detail === 'version_unknown' || detail === 'nothing_known' || detail === 'not_matched') ? detail : null

/** The words of a status: "Exploited"; with a count, a device's badge ("2 exploited"); in a sentence, "Risk accepted until 3 Mar 2027". */
export function useStatusLabel() {
  const { t } = useTranslation()
  return (code: BadgeCode, opts: { count?: number; until?: string | null } = {}) => {
    if (opts.count !== undefined && (DEVICE_STATUSES as readonly string[]).includes(code)) return t(`deviceStatus.${code}`, { count: opts.count })
    if (code === 'accepted' && opts.until) return t('findingStatus.acceptedUntil', { date: fmtDate(opts.until) })
    return t(`findingStatus.${code}`)
  }
}

/**
 * The one badge for a status (finding or device), everywhere: lists, the device page, Home, the finding page and reports. Its
 * meaning is the hover text; `to` makes it a link (a device's badge leads to that device's findings with that status).
 */
export function StatusBadge({ code, count, older, until, to, className, detail: wanted }: {
  code: BadgeCode; count?: number; until?: string | null; to?: string; className?: string
  /** A possible badge: how many of `count` are reported only for an older build, said apart ("3 possible · 2 older build"). */
  older?: number
  /** A device's checking or cannot_check badge: why, from its check state (CheckDetail). */
  detail?: CheckDetail | null
}) {
  const { t } = useTranslation()
  const words = useStatusLabel()
  const detail = detailOf(code, wanted)
  const main = code === 'possible' && older && count !== undefined ? count - older : null
  // the chip stays short ("Risk accepted"); the day it ends is a meta line beside it ("until 12 Jan 2027")
  const label = detail ? t(`deviceStatus.detail.${detail}`)
    : main === null ? words(code, { count })
    : main > 0 ? `${words(code, { count: main })} · ${t('olderBuildCount', { count: older })}` : t('olderBuildCount', { count: older })
  const { cls, Icon } = detail ? DETAIL_LOOK[detail] : LOOK[code]
  const chip = (
    <span data-status={code} data-detail={detail ?? undefined} title={t(detail ? `findingStatus.meaning.${detail}` : `findingStatus.meaning.${code}`)}
      className={cn(TAG_BASE, code === 'under_attack' || code === 'exploited' ? 'pl-1.5' : null, cls, !to && !until && className)}>
      <Icon aria-hidden strokeWidth={2.2} />
      {label}
    </span>
  )
  const badge = code === 'accepted' && until ? (
    <span className={cn('inline-flex flex-wrap items-center gap-x-1.5', !to && className)}>
      {chip}
      <span className="text-meta text-muted" data-testid="accepted-until">{t('findingStatus.untilMeta', { date: fmtDate(until) })}</span>
    </span>
  ) : chip
  if (!to) return badge
  // a badge inside a clickable row opens its own target, not the row's
  return (
    <Link to={to} onClick={(e: MouseEvent) => e.stopPropagation()}
      className={cn('inline-flex w-fit shrink-0 rounded-sm no-underline transition-opacity hover:opacity-85 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus', className)}>
      {badge}
    </Link>
  )
}
