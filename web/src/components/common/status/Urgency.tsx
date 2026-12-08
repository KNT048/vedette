import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { Code, Crosshair, Zap, type LucideIcon } from 'lucide-react'
import { cn } from '@/lib/utils'
import type { OpenFindingStatus } from '@/lib/statusCodes'
import { TAG_BASE, Tag } from '../Tag'

// Urgency, the five layers of an open finding, in three forms: the exploited marker (the only crimson in the product), the urgency
// marker (that marker for layers 1 and 2, a neutral tag for 3 and 4, quiet words for 5) and the compact glyph that leads a row.

const EXPLOITED = 'bg-danger-soft text-danger ring-1 ring-inset ring-exploited-line'
/** Under attack: the same marker, filled, with a ring that pulses (still under reduced motion: the fill says it). */
export const UNDER_ATTACK = 'relative bg-exploited-deep text-on-exploited after:pointer-events-none after:absolute after:-inset-0.75 after:rounded-md after:border after:border-exploited after:opacity-0 after:animate-pulse-ring'

/** The exploited marker. `attack`: someone on this network sent the exploit (layer 1), filled and pulsing. `children` replaces the
 *  words (a device's count, "2 exploited"). */
export function ExploitedMarker({ attack = false, title, className, children }: { attack?: boolean; title?: string; className?: string; children?: ReactNode }) {
  const { t } = useTranslation()
  const code = attack ? 'under_attack' : 'exploited'
  return (
    <span data-status={code} title={title ?? t(`findingStatus.meaning.${code}`)} className={cn(TAG_BASE, 'pl-1.5', attack ? UNDER_ATTACK : EXPLOITED, className)}>
      <Crosshair aria-hidden strokeWidth={2.4} />
      {children ?? t(`findingStatus.${code}`)}
    </span>
  )
}

const GLYPH: Partial<Record<OpenFindingStatus, LucideIcon>> = { under_attack: Crosshair, exploited: Crosshair, public_exploit: Code, critical_edge: Zap }

/** Urgency in words: the exploited marker for layers 1 and 2, a neutral tag for 3 and 4, quiet words for 5. */
export function UrgencyMarker({ status, className }: { status: OpenFindingStatus; className?: string }) {
  const { t } = useTranslation()
  if (status === 'under_attack' || status === 'exploited') return <ExploitedMarker attack={status === 'under_attack'} className={className} />
  const title = t(`findingStatus.meaning.${status}`)
  const I = GLYPH[status]
  if (I) return <Tag icon={I} title={title} className={className}>{t(`findingStatus.${status}`)}</Tag>
  return <span data-status={status} title={title} className={cn('whitespace-nowrap text-meta text-faint', className)}>{t(`findingStatus.${status}`)}</span>
}

/** Urgency, compact: the 16 px glyph that leads a row. The words sit once, in the section header above the rows, and in its name. */
export function UrgencyGlyph({ status, className }: { status: OpenFindingStatus; className?: string }) {
  const { t } = useTranslation()
  const I = GLYPH[status]
  const label = t(`findingStatus.${status}`)
  return (
    <span role="img" aria-label={label} title={`${label}: ${t(`findingStatus.meaning.${status}`)}`} data-layer={status}
      className={cn('grid size-4 shrink-0 place-items-center text-faint',
        status === 'exploited' && 'text-danger',
        status === 'under_attack' && 'rounded-full bg-exploited-deep text-on-exploited ring-3 ring-danger-soft',
        (status === 'public_exploit' || status === 'critical_edge') && 'text-muted', className)}>
      {I ? <I aria-hidden className="size-3.25" strokeWidth={2.3} /> : <i aria-hidden className="size-1 rounded-full bg-rule-strong" />}
    </span>
  )
}
