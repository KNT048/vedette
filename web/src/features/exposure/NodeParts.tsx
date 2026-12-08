import { Link, useSearchParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import { Chip } from '@/components/common/StatusChip'
import { SeverityBadge } from '@/components/common/status/SeverityBadge'
import { fmtDate, fmtDateTime, fmtRelative } from '@/lib/format'
import { isLive } from './api'
import type { Scan, TargetNode } from './types'

const link = 'link'
/** A count that opens its tab: a figure in the row's ink, underlined on hover (a column of figures, not of links). */
const countLink = 'font-medium tabular-nums text-ink no-underline underline-offset-4 hover:underline'

/** Ownership in two states: proven (green: the node's own proof, or an ancestor's, passed within the last 90 days) or not proven
 *  (yellow: never proved, the proof was withdrawn, or it has not passed for 90 days). A check since the last pass that did not find
 *  the proof is a warning under the chip, not another state. */
export function ProofChip({ node, linkParent = true }: { node: Pick<TargetNode, 'proof' | 'kind'>; linkParent?: boolean }) {
  const { t } = useTranslation('exposure')
  const p = node.proof
  const ok = p.state === 'proven' || p.state === 'covered'
  const warning = ok && !!p.last_check && !p.last_check.ok ? <span className="text-caption text-warn">{t('proof.checkFailed')}</span> : null
  const detail = p.state === 'covered' && p.covered_by
    ? <span className="max-w-48 text-caption text-muted">{t('proof.coveredBy')} {linkParent ? <Link className={link} to={`/exposure/${encodeURIComponent(p.covered_by.id)}`}>{p.covered_by.value}</Link> : p.covered_by.value}</span>
    : p.expires_at ? <span className="whitespace-nowrap text-caption text-muted">{t(ok ? 'proof.until' : 'proof.expiredOn', { date: fmtDate(p.expires_at) })}</span> : null
  return (
    <span className="grid gap-0.5">
      <Chip tone={ok ? 'ok' : 'warn'}>{t(ok ? 'proof.state.proven' : 'proof.state.notProven')}</Chip>
      {detail}
      {warning}
    </span>
  )
}

/** A run's state in the eight shared words. */
export function RunState({ scan }: { scan: Scan }) {
  const { t } = useTranslation('exposure')
  const tone = scan.status === 'done' ? 'ok' : scan.status === 'failed' ? 'danger' : scan.status === 'partial' || scan.status === 'waiting' ? 'warn' : isLive(scan) ? 'accent' : 'off'
  return <Chip tone={tone}>{t(`run.status.${scan.status}`)}</Chip>
}

/** The scan line of a node: its live scan, why Scan now is refused, or when it was last scanned. */
export function ScanCell({ node }: { node: TargetNode }) {
  const { t } = useTranslation('exposure')
  const s = node.last_scan
  if (s && isLive(s)) {
    return <span className="grid gap-0.5"><RunState scan={s} />{s.waiting_for ? <span className="text-caption text-muted">{t('run.waitingFor', { what: s.waiting_for })}</span> : null}</span>
  }
  // a missing proof is said once, by the ownership chip beside it
  if (node.blocked && node.blocked !== 'proof') return <span className="text-meta text-warn">{t(`blocked.short.${node.blocked}`)}</span>
  if (!s) return <span className="whitespace-nowrap text-meta text-muted">{t('run.never')}</span>
  const when = s.started_at ?? s.queued_at
  return (
    <span className="grid gap-0.5">
      <span className="whitespace-nowrap" title={fmtDateTime(when)}>{fmtRelative(when)}</span>
      {s.status !== 'done' ? <span><RunState scan={s} /></span> : null}
    </span>
  )
}

/** Open issues of a node: the count with the worst severity, linked to its Issues tab. */
export function IssuesCell({ node }: { node: TargetNode }) {
  const { t } = useTranslation('exposure')
  const c = node.counts
  if (c.issues === 0) return <span className="tabular-nums text-faint">0</span>
  return (
    <span className="flex items-center gap-2 whitespace-nowrap">
      <Link className={countLink} to={`/exposure/${encodeURIComponent(node.id)}?tab=issues`} aria-label={t('tree.issuesLabel', { count: c.issues, value: node.value })}>{c.issues}</Link>
      {c.worst ? <SeverityBadge severity={c.worst} /> : null}
    </span>
  )
}

/** Open services of a node, with how many answered HTTP, linked to its Services tab. */
export function ServicesCell({ node }: { node: TargetNode }) {
  const { t } = useTranslation('exposure')
  const c = node.counts
  if (c.services === 0) return <span className="tabular-nums text-faint">0</span>
  return (
    <span className="grid gap-0.5">
      <Link className={countLink} to={`/exposure/${encodeURIComponent(node.id)}?tab=services`} aria-label={t('tree.servicesLabel', { count: c.services, value: node.value })}>{c.services}</Link>
      {c.web > 0 ? <span className="text-caption text-muted">{t('tree.web', { count: c.web })}</span> : null}
    </span>
  )
}

/** A day as a row says it: relative while recent ("yesterday", "3 days ago"), the date after two weeks. */
function day(iso: string) {
  return Date.now() - Date.parse(iso) > 14 * 86_400_000 ? fmtDate(iso) : fmtRelative(iso)
}

/** When a row was first and last seen: one time when both are the same day ("yesterday"), else "first 3 days ago · last yesterday";
 *  the exact times on hover. */
export function Seen({ i }: { i: { first_seen: string; last_seen: string } }) {
  const { t } = useTranslation('exposure')
  const same = fmtDate(i.first_seen) === fmtDate(i.last_seen)
  return (
    <span className="whitespace-nowrap text-meta" title={`${fmtDateTime(i.first_seen)} – ${fmtDateTime(i.last_seen)}`}>
      {same ? day(i.last_seen) : t('seen.firstLast', { first: day(i.first_seen), last: day(i.last_seen) })}
    </span>
  )
}

/** A link to another tab of this page that keeps the page's other parameters (a list's page and filters). */
export function useTabHref() {
  const [params] = useSearchParams()
  return (tab: string, hash = '') => { const p = new URLSearchParams(params); p.set('tab', tab); return `?${p}${hash}` }
}
