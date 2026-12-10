import { useTranslation } from 'react-i18next'
import { CalendarClock, Eye, ShieldAlert } from 'lucide-react'
import { fmtDate, fmtDateTime } from '@/lib/format'
import { portWords } from '@/lib/portWords'
import { cn } from '@/lib/utils'
import type { HandledLike as Handled } from '@/features/findings/types'

/**
 * What Vedette checks on a person's mitigation, under its handled line (which already says the measure, so this line does not repeat
 * it): a network reading after the mark that still reached the flaw ("Mitigation not seen: after it was marked, a network scan still saw
 * OpenSSH 9.6p1 answering (10 Dec 2026, 09:21)") and the review day ("Review the measure on 10 Mar 2027", or "Review due since 10 Mar
 * 2027"), and the ports the check watches ("Watching port 443"; any network scan of the software when the mark names none). A mitigation is not a close: the flaw is still there, and a person decides what each check means. Nothing for any other
 * handling.
 */
export function MitigationLine({ handled: h, className }: { handled: Handled; className?: string }) {
  const { t } = useTranslation()
  if (h.resolution !== 'mitigated') return null
  const seen = h.mitigation_seen
  return (
    <span data-testid="mitigation-line" className={cn('grid gap-0.5 text-meta', className)}>
      {seen ? (
        <span data-testid="mitigation-not-seen" className="inline-flex items-start gap-1 text-warn">
          <ShieldAlert aria-hidden className="mt-0.5 size-3.5 shrink-0" />
          <span className="[overflow-wrap:anywhere]">
            {t('mitigation.notSeen', { what: seen.what, at: fmtDateTime(seen.at) })}
          </span>
        </span>
      ) : null}
      {h.watched_ports ? (
        <span data-testid="mitigation-watching" className="inline-flex items-center gap-1 text-muted">
          <Eye aria-hidden className="size-3.5 shrink-0" />
          {h.watched_ports.length ? t('mitigation.watching', { count: h.watched_ports.length, ports: portWords(t, h.watched_ports, 'conjunction') }) : t('mitigation.watchingAny')}
        </span>
      ) : null}
      {h.review_at ? (
        <span data-testid="mitigation-review" data-due={h.review_due || undefined} className={cn('inline-flex items-center gap-1', h.review_due ? 'text-warn' : 'text-muted')}>
          <CalendarClock aria-hidden className="size-3.5 shrink-0" />
          {t(h.review_due ? 'mitigation.reviewDue' : 'mitigation.reviewOn', { date: fmtDate(h.review_at) })}
        </span>
      ) : null}
    </span>
  )
}
