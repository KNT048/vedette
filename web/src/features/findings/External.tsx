// Findings › Open (S-EXP-2): the exploited vulnerabilities External exposure found on the public addresses, as groups of the list
// beside the devices' own. By device, each public target (a domain or an IP address) is a group, as a device is; by fix, the issues
// that one update clears (same product, same fixed release) are a group, as a fix is, and an issue with no product named is a group of
// its own under its title. Each carries the External tag and its own counts: the chips and the page's counts stay the devices'.
// All sit at the Exploited layer: those with strong evidence head its section, those that may be a false alarm close it, after the
// devices' (a group is strong when one of its issues is), each in the box's order. Shown under Exploited and All,
// hidden under the other chips, and the search box filters them too. A row opens the issue on its target's page, where it is closed.
// The list is read only while the Open tab shows them; while External exposure is off, one quiet line says so and nothing is asked.
import { useMemo, useState } from 'react'
import { useNavigate } from 'react-router'
import { useTranslation } from 'react-i18next'
import { Globe } from 'lucide-react'
import { CveRow, DeviceRow, FixRow, ListActions, ShowMore } from '@/components/common/ListTable'
import { Tag } from '@/components/common/Tag'
import { TextLink } from '@/components/common/TextLink'
import { useCan } from '@/lib/session'
import { useExploitedIssues } from '@/features/exposure/api'
import { ExternalTag, issueLink, useHowFound, useIssueAction, whereOf } from '@/features/exposure/exploited'
import type { ExploitedIssue } from '@/features/exposure/types'
import { useOverview } from './api'
import { when } from './sections'
import { statusesOf } from './StatusFilter'

const fmt = (n: number) => n.toLocaleString('en-US')
const TOP = 6 // issue rows a group shows before "Show all", as a fix's CVE rows
const BANDS = ['critical', 'high', 'medium', 'low', 'info'] as const
const worstOf = (xs: ExploitedIssue[]) => BANDS.find((b) => xs.some((i) => i.severity === b)) ?? null
/** What a group counts, in the list's CVE column: the CVEs of its issues. */
const cvesOf = (xs: ExploitedIssue[]) => xs.reduce((n, i) => n + i.cves.length, 0)
/** The target's page on its Issues tab, where its issues are closed. */
const targetIssues = (id: string) => `/exposure/${encodeURIComponent(id)}?tab=issues`

/** The urgency filter shows the Exploited layer: All, Exploited, or a set of statuses that holds it. */
export const showsExploited = (status: string) => !status || statusesOf(status).includes('exploited')

/** The public issues the list shows under its search and urgency filter, in the box's order (the strongest first). `pending` while
 *  they are not known yet, so the list appears once with them in place. Never on one device's list. */
export function useExternal({ q, status, device }: { q: string; status: string; device: string }) {
  const shown = !device && showsExploited(status)
  const overview = useOverview(shown)
  const pub = overview.data?.public
  const want = shown && !!pub?.exploited
  const list = useExploitedIssues(want)
  const items = useMemo(() => {
    if (!want || !list.data) return []
    const words = q.trim().toLowerCase()
    if (!words) return list.data.items
    return list.data.items.filter((i) => [...i.cves, i.title, i.product ?? '', i.host, whereOf(i), i.target.value].some((x) => x.toLowerCase().includes(words)))
  }, [want, list.data, q])
  return { items, pending: shown && (overview.isPending || (want && list.isPending)), error: want ? list.error : null, refetch: () => void list.refetch() }
}

export type TargetGroup = { key: string; target: ExploitedIssue['target']; items: ExploitedIssue[] }
export type IssueFixGroup = { key: string; items: ExploitedIssue[] }

/** One group per public target, in the order of its first issue. */
export function byTarget(items: ExploitedIssue[]): TargetGroup[] {
  const m = new Map<string, TargetGroup>()
  for (const i of items) {
    const g = m.get(i.target.id) ?? { key: `external:target:${i.target.id}`, target: i.target, items: [] }
    g.items.push(i)
    m.set(i.target.id, g)
  }
  return [...m.values()]
}

/** One group per update: the issues of one product with the same fixed release share it; an issue with no product named is its own. */
export function byIssueFix(items: ExploitedIssue[]): IssueFixGroup[] {
  const m = new Map<string, IssueFixGroup>()
  for (const i of items) {
    const key = i.product ? `external:fix:${i.product}\u0000${i.fixed_in ?? ''}` : `external:issue:${i.issue_id}`
    const g = m.get(key) ?? { key, items: [] }
    g.items.push(i)
    m.set(key, g)
  }
  return [...m.values()]
}

/** "2 with strong evidence, 4 may be false alarms", counted in CVEs as the group's count is. */
function useSplit() {
  const { t } = useTranslation('findings')
  return (xs: ExploitedIssue[]) => {
    const all = cvesOf(xs)
    const strong = cvesOf(xs.filter((i) => i.strong))
    const weak = all - strong
    return !weak ? t('external.allSure', { count: all }) : !strong ? t('external.noneSure', { count: all })
      : t('external.split', { strong: fmt(strong), weak: fmt(weak) })
  }
}

/** By device: a public target as a device is, its name a link to its page, its issues one row each when opened. */
export function TargetGroupRow({ group, open, onToggle }: { group: TargetGroup; open: boolean; onToggle: () => void }) {
  const { t } = useTranslation('findings')
  const split = useSplit()
  const { target, items } = group
  return (
    <DeviceRow icon={Globe} name={target.value} to={`/exposure/${encodeURIComponent(target.id)}`} status="exploited" severity={worstOf(items)}
      count={cvesOf(items)} note={split(items)} tags={<ExternalTag />} open={open} onToggle={onToggle} toggleLabel={t('external.toggle', { target: target.value })}>
      <IssueRows items={items} whereInNote />
      <ListActions><TextLink to={targetIssues(target.id)}>{t('external.closeThere')}</TextLink></ListActions>
    </DeviceRow>
  )
}

/** By fix: the update that clears the issues as a fix is ("Update wp-file-manager to 6.9 or later"), where they were seen in the
 *  devices column. */
export function IssueFixRow({ group, open, onToggle }: { group: IssueFixGroup; open: boolean; onToggle: () => void }) {
  const { t } = useTranslation('findings')
  const action = useIssueAction()
  const { items } = group
  const first = items[0]!
  const title = action(first)
  const versions = [...new Set(items.map((i) => i.version ?? '').filter(Boolean))]
  const installed = !versions.length ? '' : versions.length <= 2 ? t('open.installed', { versions: versions.join(', ') })
    : t('open.installedMore', { versions: versions.slice(0, 2).join(', '), count: versions.length - 2 })
  const targets = [...new Set(items.map((i) => i.target.id))]
  return (
    <FixRow title={title} tag={<ExternalTag />} note={installed} status="exploited" severity={worstOf(items)} devices={[...new Set(items.map(whereOf))]}
      count={cvesOf(items)} open={open} onToggle={onToggle}>
      {/* titled by its one issue: the rows need not say it again */}
      <IssueRows items={items} withTitle={title !== first.title} />
      <ListActions><TextLink to={targets.length === 1 ? targetIssues(targets[0]!) : '/exposure'}>{t('external.closeThere')}</TextLink></ListActions>
    </FixRow>
  )
}

/** The issues of a group, one row each: the CVE, its title (it yields first, down to a few words), how it was found and when it was
 *  last seen, its severity, and where (the devices column; in the note where that column is folded, by device). The first few, then
 *  "Show all". */
function IssueRows({ items, withTitle = true, whereInNote = false }: { items: ExploitedIssue[]; withTitle?: boolean; whereInNote?: boolean }) {
  const { t } = useTranslation('findings')
  const navigate = useNavigate()
  const how = useHowFound()
  const [shown, setShown] = useState(TOP)
  return (
    <>
      {items.slice(0, shown).map((i) => (
        <CveRow key={i.issue_id} cve={i.cves[0]!} status="exploited" severity={i.severity} device={whereInNote ? undefined : whereOf(i)} deviceTitle={`${whereOf(i)} (${i.target.value})`}
          note={[whereInNote ? whereOf(i) : '', how(i), t('external.seen', { when: when(i.last_seen) })].filter(Boolean).join(' · ')} onOpen={() => navigate(issueLink(i))}>
          {i.cves.length > 1 ? <span title={t('external.moreCves', { count: i.cves.length - 1 })} className="shrink-0 text-caption font-semibold text-muted tabular-nums">+{fmt(i.cves.length - 1)}</span> : null}
          {i.ransomware ? <Tag tone="danger" title={t('common:publicIssue.ransomwareHint')}>{t('common:publicIssue.ransomware')}</Tag> : null}
          {withTitle ? <span title={i.title} className="min-w-40 flex-1 truncate text-meta text-ink">{i.title}</span> : null}
        </CveRow>
      ))}
      {items.length > TOP ? (
        <ShowMore shown={Math.min(shown, items.length)} total={items.length} expanded={shown > TOP}
          onAll={() => setShown(items.length)} onMore={() => setShown(items.length)} onFewer={() => setShown(TOP)} />
      ) : null}
    </>
  )
}

/** External exposure off: one quiet line above the list, with the way to turn it on for an admin. Nothing while it is on. */
export function ExternalOff() {
  const { t } = useTranslation('findings')
  const pub = useOverview().data?.public
  const admin = useCan('admin')
  if (pub !== null) return null
  return (
    <p data-testid="external-off" className="text-meta text-muted">
      {t('external.off')}{admin ? <>{' '}<TextLink to="/settings/modules#module-exposure">{t('external.turnOn')}</TextLink></> : null}
    </p>
  )
}
