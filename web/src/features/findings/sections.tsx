// The parts the finding's drawer (Findings › Open) and its page share, so one finding reads the same in both: why it matters (the
// urgency's reasons as a short timeline, how the flaw is reached, the exploit likelihood), the affected device, the evidence in a few
// facts, the history and the references. Each fact once: the header of the drawer or the page holds the id, severity, urgency and
// device name; these only add to it.
import type { ReactNode } from 'react'
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { ExternalLink, Globe } from 'lucide-react'
import { DrawerFacts } from '@/components/common/Drawer'
import { Tag } from '@/components/common/Tag'
import { TextLink } from '@/components/common/TextLink'
import { VerificationLine } from '@/components/common/status'
import { kindLabel } from '@/lib/deviceTypes'
import { fmtDate, fmtDateTime, fmtPercent, fmtRelative } from '@/lib/format'
import { OPEN_FINDING_STATUSES } from '@/lib/statusCodes'
import { cn } from '@/lib/utils'
import { useCan } from '@/lib/session'
import { canConfirm } from './Confirm'
import { useFindingAgentGone } from './agentNow'
import { NotAdded } from './NotAdded'
import { asAsset, deviceLink, usePublicKind } from './parts'
import type { DeviceRef, FindingDetail, Reason, Urgency, View } from './types'

type Fact = { label: string; value: ReactNode }
const DAY = 86_400_000
/** A date as people read it: relative while recent ("3 days ago"), the date after about two weeks. */
export function when(iso: string | null | undefined): string {
  if (!iso) return '–'
  const at = new Date(iso.length === 10 ? `${iso}T00:00:00` : iso).getTime()
  return Date.now() - at < 14 * DAY ? fmtRelative(iso) : fmtDate(iso)
}

/** The CVSS vector in the words a non-expert needs: how the flaw is reached, whether a login or a click is needed. */
export function useReach() {
  const { t } = useTranslation('findings')
  return (vector: string | null | undefined): string => {
    if (!vector) return ''
    const m = Object.fromEntries(vector.split('/').map((p) => p.split(':') as [string, string]))
    const parts = [
      m.AV ? t(`reach.av.${m.AV}`, { defaultValue: '' }) : '',
      m.PR ? t(`reach.pr.${m.PR}`, { defaultValue: '' }) : '',
      m.UI ? t(`reach.ui.${m.UI === 'R' ? 'R' : m.UI === 'N' ? 'N' : 'A'}`, { defaultValue: '' }) : '',
    ].filter(Boolean)
    return parts.join(', ')
  }
}

/** Why the finding matters now, one line per signal, the most urgent first: "Exploited, says CISA KEV · 11 Feb 2026".
 *  A finding with no sign of attacks says so in one line. */
export function ReasonsTimeline({ urgency }: { urgency: Pick<Urgency, 'reasons' | 'internet'> }) {
  const { t } = useTranslation('findings')
  const reasons = [...urgency.reasons].sort((a, b) => a.layer - b.layer)
  if (!reasons.length && !urgency.internet) return <p className="text-sm text-muted">{t('why.none')}</p>
  return (
    <ol className="grid gap-3" data-testid="why-timeline">
      {reasons.map((r, i) => <ReasonItem key={`${r.source}-${i}`} r={r} />)}
      {urgency.internet ? (
        <li className="grid grid-cols-[14px_minmax(0,1fr)] gap-2.5">
          <i aria-hidden className="mt-1.5 size-2 rounded-full bg-accent-vivid" />
          <div className="grid gap-0.5">
            <p className="inline-flex items-center gap-1.5 text-sm text-ink"><Globe aria-hidden className="size-3.5 text-faint" />{t('why.internet')}</p>
            <p className="text-meta text-faint">{t('why.internetSeen', { date: fmtDate(urgency.internet) })}</p>
          </div>
        </li>
      ) : null}
    </ol>
  )
}

function ReasonItem({ r }: { r: Reason }) {
  const { t } = useTranslation('findings')
  const status = OPEN_FINDING_STATUSES[r.layer - 1]!
  const hot = r.layer <= 2
  const source = r.url ? <a href={r.url} target="_blank" rel="noopener noreferrer" className="link">{r.name}</a> : r.name
  return (
    <li className="grid grid-cols-[14px_minmax(0,1fr)] gap-2.5" data-layer={r.layer}>
      <i aria-hidden className={cn('mt-1.5 size-2 rounded-full', hot ? 'bg-exploited' : 'border border-rule-strong bg-surface')} />
      <div className="grid gap-0.5">
        <p className="text-sm text-ink">
          {r.source === 'cvss' ? (r.detail ?? r.name) : <>{t(`common:findingStatus.${status}`)}{', '}{t('why.says')}{' '}{source}</>}
        </p>
        <p className="text-meta text-faint">{when(r.date)}{r.detail && r.source !== 'cvss' ? ` · ${r.detail}` : ''}{r.due ? ` · ${t('why.due', { date: fmtDate(r.due) })}` : ''}</p>
      </div>
    </li>
  )
}

/** The facts under the reasons: how the flaw is reached, the exploit likelihood, ransomware and the deadline that passed. */
export function WhyFacts({ view, detail, epss }: { view: View | undefined; detail: FindingDetail | undefined; epss?: number | null }) {
  const { t } = useTranslation('findings')
  const reach = useReach()(view?.severity?.vector)
  const likelihood = epss ?? detail?.kev?.epss ?? null
  const items: (Fact | null)[] = [
    reach ? { label: t('why.reach'), value: reach } : null,
    likelihood !== null ? { label: t('why.epss'), value: <span className="tabular-nums">{t('why.epssValue', { score: fmtPercent(likelihood) })}</span> } : null,
    detail?.kev?.ransomware ? { label: t('why.ransomware'), value: <Tag tone="danger">{t('meta.ransomware')}</Tag> } : null,
  ]
  const shown = items.filter((x): x is Fact => !!x)
  return shown.length ? <div className="mt-3"><DrawerFacts items={shown} /></div> : null
}

/** The device the finding is on: its page, kind and address; Add device and Ignore while nobody added it; the other software lines
 *  of the device this CVE is open on. */
export function DeviceFacts({ device, view }: { device: DeviceRef; view?: View }) {
  const { t } = useTranslation('findings')
  const publicKind = usePublicKind()
  const same = view?.same_cve ?? []
  const notAdded = !device.added && !device.ignored && !device.public
  return (
    <div className="grid gap-3">
      <DrawerFacts items={[
        { label: t('affected.name'), value: <TextLink to={deviceLink(device)} className="[overflow-wrap:anywhere]">{device.name}</TextLink> },
        { label: t('affected.kind'), value: <>{publicKind(device) ?? kindLabel(device.kind)}{notAdded ? <Tag>{t('notAdded.chip')}</Tag> : null}</> },
        // a public target is its address: its name says it already
        ...(device.public ? [] : [{ label: t('affected.address'), value: device.ip ? <code className="font-mono text-meta">{device.ip}</code> : <span className="text-muted">{t('noIp')}</span> }]),
        ...(same.length ? [{ label: t('affected.alsoOpen'), value: t('affected.alsoOpenOn', { software: same.map((s) => s.software?.name ?? t('rec.theSoftware')).join(', ') }) }] : []),
      ]} />
      {notAdded ? (
        <div className="grid gap-2 rounded-md bg-subtle px-3 py-2.5 text-meta text-muted">
          <p>{t('notAdded.body')}</p>
          <NotAdded asset={asAsset(device)} />
        </div>
      ) : null}
    </div>
  )
}

/** The verification and the few facts of the evidence: what Vedette saw, the version reported, what would confirm it, first and last
 *  match. The full evidence (requests, how to check it yourself) is on the finding's page. `waysFollow`: the page's own "How to
 *  confirm it" follows and ends with Confirm affected, so the "To confirm it" fact keeps its reason without saying that again. */
export function EvidenceFacts({ view, detail, waysFollow }: { view: View | undefined; detail: FindingDetail | undefined; waysFollow?: boolean }) {
  const { t } = useTranslation('findings')
  const admin = useCan('admin') // only an admin can confirm: the sentence offers it to no one else
  const v = view?.verification
  const kv = detail?.known_version
  const items: (Fact | null)[] = [
    v ? { label: t('evidence.status'), value: <VerificationLine {...v} /> } : null,
    detail?.evidence?.summary ? { label: t('evidence.saw'), value: <span className="[overflow-wrap:anywhere]">{detail.evidence.summary}</span> } : null,
    kv?.seen_at && detail ? { label: t('evidence.version'), value: <VersionFact f={detail} /> } : null,
    detail?.suspected_why ? { label: t('evidence.toConfirm'), value: <span data-testid="suspected-why" className="[overflow-wrap:anywhere]">{admin && canConfirm(detail) && !waysFollow ? `${detail.suspected_why} ${t('evidence.confirmYourself')}` : detail.suspected_why}</span> } : null,
    { label: t('evidence.firstFound'), value: when(view?.first_seen ?? detail?.first_seen) },
    { label: t('evidence.lastMatched'), value: when(view?.last_seen ?? detail?.last_seen) },
  ]
  return <DrawerFacts items={items.filter((x): x is Fact => !!x)} />
}

/** The version Vedette compared and where it came from: "QNAP Photo Station 6.0.20: listed by the latest network scan, on …"; an
 *  agent that no longer reports the device gave its last list. */
function VersionFact({ f }: { f: FindingDetail }) {
  const { t } = useTranslation('findings')
  const gone = useFindingAgentGone(f)
  const kv = f.known_version!
  return <span className="[overflow-wrap:anywhere]">{t(`meta.version.${kv.source === 'agent' && gone ? 'agentLast' : kv.source}`, { software: kv.software, version: kv.version, date: fmtDateTime(kv.seen_at) })}</span>
}

/** The finding's history, the newest first: what happened, when and who. */
export function HistoryList({ f }: { f: FindingDetail }) {
  const { t } = useTranslation('findings')
  const label = (a: string) => (a.startsWith('applied:') ? t('history.applied', { item: t(`history.item.${a.slice(8)}`, { defaultValue: a.slice(8) }) }) : t(`history.${a}`, { defaultValue: a }))
  return (
    <ol className="grid gap-3 border-l border-rule pl-4" data-testid="history">
      {[...f.history].reverse().map((h, i) => (
        <li key={`${h.ts}-${i}`} className="relative grid text-sm before:absolute before:top-1.5 before:-left-5 before:size-1.5 before:rounded-full before:bg-rule-strong">
          <span className="font-medium text-ink">{label(h.action)}</span>
          <span className="text-caption text-faint" title={fmtDateTime(h.ts)}>{when(h.ts)} · {h.user === 'system' ? t('history.system') : h.user}</span>
          {h.note ? <span className="text-meta text-muted [overflow-wrap:anywhere]">{h.note}</span> : null}
        </li>
      ))}
    </ol>
  )
}

/** The pages behind the finding, each once, with a short label and its host: the fix's advisory, the sources of its urgency, the
 *  exploited list's links, the CVE record and the CVE's own page here. */
export function References({ cve, view, detail }: { cve: string; view: View | undefined; detail: FindingDetail | undefined }) {
  const { t } = useTranslation('findings')
  const refs: { label: string; url: string }[] = []
  const add = (label: string, url: string | null | undefined) => { if (url && /^https?:\/\//i.test(url) && !refs.some((x) => x.url === url)) refs.push({ label, url }) }
  if (view?.fix.url) add(t('refs.advisory', { product: view.fix.product }), view.fix.url)
  for (const r of view?.urgency.reasons ?? []) add(r.name, r.url)
  for (const l of detail?.kev?.links ?? []) add(hostOf(l), l)
  add(t('refs.nvd'), `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}`)
  return (
    <ul className="grid">
      <li className="border-b border-rule">
        <Link to={`/cve/${encodeURIComponent(cve)}`} className="flex items-center gap-3 py-2 text-sm text-ink no-underline hover:text-accent">
          <span className="min-w-0 flex-1 truncate">{t('refs.cvePage', { cve })}</span>
          <span className="text-caption text-faint">{t('refs.here')}</span>
        </Link>
      </li>
      {refs.map((x) => (
        <li key={x.url} className="border-b border-rule last:border-b-0">
          <a href={x.url} target="_blank" rel="noopener noreferrer" className="flex items-center gap-3 py-2 text-sm text-ink no-underline hover:text-accent">
            <span className="min-w-0 flex-1 truncate">{x.label}</span>
            {x.label !== hostOf(x.url) ? <span className="max-w-[45%] truncate text-caption text-faint">{hostOf(x.url)}</span> : null}
            <ExternalLink aria-hidden className="size-3.5 shrink-0 text-faint" />
          </a>
        </li>
      ))}
    </ul>
  )
}

export const hostOf = (url: string) => { try { return new URL(url).hostname.replace(/^www\./, '') } catch { return url } }
