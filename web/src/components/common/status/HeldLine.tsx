import { useTranslation } from 'react-i18next'
import { CircleDashed } from 'lucide-react'
import { fmtDate } from '@/lib/format'
import { cn } from '@/lib/utils'
import type { Held } from '@/features/findings/types'

/**
 * Why an open finding the data no longer detects stays open: "Held open: Vedette no longer detects it, but no fix is stated for this
 * release line (24 Nov 2026)". Only a stated fix or a person closes it. The box's note, when it wrote one (after an update: what the
 * device runs now and the fix the CVE record states), is the line's hover text; the finding's page and drawer say it in full (HeldNotice).
 */
export function HeldLine({ held: h, className }: { held: Held; className?: string }) {
  const { t } = useTranslation()
  return (
    <span data-testid="held-line" data-cause={h.cause} title={h.note ?? undefined} className={cn('inline-flex items-center gap-1 text-meta text-muted', className)}>
      <CircleDashed aria-hidden className="size-3.5 shrink-0 text-warn" />
      {t('held.line', { why: t(`held.cause.${h.cause}`), date: fmtDate(h.at) })}
    </span>
  )
}
