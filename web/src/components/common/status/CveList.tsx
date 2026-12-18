import { useEffect, useRef, useState, type MouseEvent, type ReactNode } from 'react'
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { cn } from '@/lib/utils'
import { FINDING_STATUSES, type FindingStatusCode } from '@/lib/statusCodes'
import type { Held, Urgency, Verification } from '@/features/findings/types'
import { FindingStatusLines } from './FindingStatusLines'
import { SeverityBadge } from './SeverityBadge'
import { StatusBadge } from './StatusBadge'
import { asSeverity, BANDS, severityRank, type Band, type SeverityValue } from './severity'

/** One CVE of a list. `severity` undefined: the list has no severity data; null: the CVE is no score. `to` defaults to the
 *  CVE page; a finding's list links to the finding. `urgency` and `verification` (a finding's row): its status lines, drawn under
 *  the row in `rows` mode with its status, as on the finding's page. */
export type CveItem = {
  cve: string; id?: string; severity?: SeverityValue | Band | null; status?: FindingStatusCode; to?: string
  urgency?: Pick<Urgency, 'reasons' | 'internet'>; verification?: Verification; held?: Held | null
}

/** How many CVEs show before "+N more": the most severe first, and never more than this many even when all are Critical or High (a
 *  line with 121 High CVEs is one line to update, not 121 rows to read). */
export const CVE_FIRST = 8

const urgent = (b: Band | undefined) => b === 'critical' || b === 'high'
const statusRank = (s: FindingStatusCode | undefined) => (s ? FINDING_STATUSES.indexOf(s) : FINDING_STATUSES.length)

/**
 * Every list of CVEs: most severe first, each with its own severity and a link, a count line ("2 Critical · 18 High · 5 Medium"),
 * Critical and High shown (at most `first`, CVE_FIRST by default) and the rest one click away ("+12 Medium/Low"). Without severity
 * data the server's order stays and the first `first` show. `first` 0 shows only the count line and "Show N CVEs" (a list that names
 * the fix, where the CVEs are detail). `rows` puts one CVE per line (with its status when `showStatus`, and `action` after it); the
 * default is a wrapping run. `all` shows every CVE (a printed report). `ordered` keeps the items' own order (a findings list the server
 * ordered: urgency, EPSS, the newer CVE, then severity) and shows its first `first`.
 */
export function CveList({ items, label, rows = false, showStatus = false, action, all = false, first: firstN = CVE_FIRST, ordered = false, className }: {
  items: CveItem[]; label: string; rows?: boolean; showStatus?: boolean; action?: (item: CveItem) => ReactNode; all?: boolean; first?: number; ordered?: boolean; className?: string
}) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const list = useRef<HTMLUListElement>(null)
  const scored = items.some((i) => i.severity !== undefined)
  const bySeverity = scored && !ordered
  const sorted = bySeverity
    ? [...items].sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || statusRank(a.status) - statusRank(b.status) || a.cve.localeCompare(b.cve))
    : items
  const top = bySeverity ? sorted.filter((i) => urgent(asSeverity(i.severity)?.band)) : []
  const first = (top.length ? top : sorted).slice(0, firstN)
  const shown = all || open ? sorted : first
  const hidden = sorted.slice(first.length)
  // #808: the button goes away, so focus moves to the first CVE it revealed, not back to the top of the page
  useEffect(() => { if (open) list.current?.querySelectorAll('a')[first.length]?.focus() }, [open, first.length])
  if (!items.length) return null

  const counts = scored && items.length > 1 ? countLine(t, items) : null
  const hiddenBands = [...new Set(hidden.map((i) => asSeverity(i.severity)?.band))].filter((b): b is Band => !!b)
  return (
    <div className={cn('grid gap-1', className)}>
      {counts ? <p className="text-meta text-faint tabular-nums">{counts}</p> : null}
      {shown.length ? <ul ref={list} aria-label={label} className={rows ? 'grid gap-1' : 'flex flex-wrap gap-x-3 gap-y-1'}>
        {shown.map((i) => (
          <li key={`${i.cve}-${i.id ?? ''}`} className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <Link to={i.to ?? `/cve/${encodeURIComponent(i.cve)}`} onClick={(e: MouseEvent) => e.stopPropagation()}
              className="link whitespace-nowrap font-mono text-caption">{i.cve}</Link>
            {i.severity !== undefined ? <SeverityBadge severity={i.severity} compact /> : null}
            {showStatus && i.status ? <StatusBadge code={i.status} /> : null}
            {action ? action(i) : null}
            {rows && showStatus && i.status && (i.urgency || i.verification)
              ? <FindingStatusLines badge={false} className="basis-full" value={{ status: i.status, urgency: i.urgency, verification: i.verification, held: i.held }} />
              : null}
          </li>
        ))}
      </ul> : null}
      {!all && hidden.length ? (
        <button type="button" onClick={(e) => { e.stopPropagation(); setOpen((o) => !o) }} aria-expanded={open}
          className="link-action w-fit">
          {open ? t('cveList.fewer')
            : !first.length ? t('cveList.show', { count: hidden.length })
            : hiddenBands.length ? t('cveList.more', { count: hidden.length, bands: hiddenBands.map((b) => t(`severity.${b}`)).join('/') })
            : t('cveList.moreAny', { count: hidden.length })}
        </button>
      ) : null}
    </div>
  )
}

/** "2 Critical · 18 High · 5 Medium · 1 no score" */
function countLine(t: ReturnType<typeof useTranslation>['t'], items: CveItem[]) {
  const by = new Map<Band | 'unscored', number>()
  for (const i of items) {
    const b = asSeverity(i.severity)?.band ?? 'unscored'
    by.set(b, (by.get(b) ?? 0) + 1)
  }
  return [...BANDS, 'unscored' as const].filter((b) => by.has(b))
    .map((b) => (b === 'unscored' ? t('cveList.unscored', { count: by.get(b) }) : `${by.get(b)} ${t(`severity.${b}`)}`)).join(' · ')
}
