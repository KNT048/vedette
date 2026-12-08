import { useTranslation } from 'react-i18next'
import { InfoTip } from '@/components/common/InfoTip'
import { cn } from '@/lib/utils'
import { asSeverity, type Band, type SeverityValue } from './severity'

/** The dot colour of each band; `info` and `none` share the neutral dot. */
export const BAND_DOT: Record<Band, string> = {
  critical: 'bg-sev-critical', high: 'bg-sev-high', medium: 'bg-sev-medium', low: 'bg-sev-low', none: 'bg-sev-none', info: 'bg-sev-none',
}
const LEVEL: Record<Band, number> = { critical: 4, high: 3, medium: 2, low: 1, none: 0, info: 0 }

/** Kept for callers that drew the old four-bar meter: it is now the band's dot. Decorative: the word carries the meaning. */
export function SeverityMeter({ level, className }: { level: number; className?: string }) {
  const band = (['none', 'low', 'medium', 'high', 'critical'] as const)[Math.max(0, Math.min(4, level))]!
  return <i aria-hidden data-level={level} className={cn('inline-block size-1.75 shrink-0 rounded-full', BAND_DOT[band], className)} />
}

/**
 * A CVE's severity, wherever a CVE is shown: a dot in the band's colour, the band in words and the CVSS score in tabular figures
 * ("● Critical 9.8"). Never colour alone, never instead of the status. No score known: a hollow dot and "No score", never 0.
 * The CVSS version and vector are on hover; `detail` puts them, with FIRST's credit, behind an ⓘ (the finding page).
 * `compact` is accepted for older callers and draws the same chip: there is one severity chip.
 */
export function SeverityChip({ severity, detail = false, className }: {
  severity: SeverityValue | Band | null | undefined; detail?: boolean; compact?: boolean; className?: string
}) {
  const { t } = useTranslation()
  const v = asSeverity(severity)
  if (!v) {
    return (
      <span data-band="unscored" className={cn('inline-flex items-center gap-1.5 whitespace-nowrap text-meta text-faint', className)}>
        <i aria-hidden className="inline-block size-1.75 shrink-0 rounded-full ring-2 ring-inset ring-sev-unscored" />
        {t('severityBadge.unscored')}
      </span>
    )
  }
  const word = t(`severity.${v.band}`)
  const score = typeof v.score === 'number' ? v.score.toFixed(1) : null
  const cvss = score && v.version ? t('severityBadge.cvss', { version: v.version, score }) : null
  const label = score ? `${word} ${score}` : word
  return (
    <span className={cn('inline-flex items-center gap-1', className)}>
      <span data-band={v.band} title={cvss ? [cvss, v.vector].filter(Boolean).join('\n') : undefined}
        className="inline-flex w-fit items-center gap-1.5 whitespace-nowrap text-meta">
        <SeverityMeter level={LEVEL[v.band]} className={BAND_DOT[v.band]} />
        <span className="font-medium text-ink">{word}</span>
        {score ? <span className="text-faint tabular-nums">{score}</span> : null}
      </span>
      {detail && cvss ? (
        <InfoTip topic={label} className="print:hidden">
          <span className="block">{cvss}</span>
          {/* FIRST's terms: a score is shown with its vector, and CVSS is credited to FIRST */}
          {v.vector ? <code className="block font-mono text-caption [overflow-wrap:anywhere]">{v.vector}</code> : null}
          <span className="block text-muted">{t('severityBadge.first')}</span>
        </InfoTip>
      ) : null}
    </span>
  )
}

/** The name every page already uses: the one severity chip. */
export const SeverityBadge = SeverityChip
