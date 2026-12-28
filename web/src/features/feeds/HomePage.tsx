import { useEffect, useId, useState, type MouseEvent } from 'react'
import { Link, useNavigate } from 'react-router'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Code } from 'lucide-react'
import { Collapse } from '@/components/ui/collapse'
import { Notice, Section } from '@/components/common/PageHeader'
import { CveList } from '@/components/common/status'
import { EmptyState, QueryState } from '@/components/common/States'
import { Tag } from '@/components/common/Tag'
import { ExpandToggle, ListRow, ListToolbar, RowList } from '@/components/common/ListParts'
import { Drawer } from '@/components/common/Drawer'
import { TextAction, TextLink } from '@/components/common/TextLink'
import { Button } from '@/components/ui/button'
import { Segmented } from '@/components/ui/segmented'
import { fmtDate, fmtPercent, fmtWhen, rawProductLine } from '@/lib/format'
import { useCan } from '@/lib/session'
import { useAnswerWeekly, useFeedStatus, useHot, useWeekly } from './api'
import { YouHaveCell } from './YouHaveCell'
import { HomeDashboard } from './HomeDashboard'
import { useHome } from './homeSummary'
import { whenOf } from './when'
import { useModuleEnabled } from '@/lib/modules'
import { AlertChannelPrompt } from '@/features/core/AlertChannelPrompt'
import { AiBudgetPrompt } from '@/features/ai/Budget'
import { loadedPart } from '@/components/common/loadedPart'
import type { HotRow, WeeklyItem, YouHave } from './types'
import { errorText } from '@/lib/errorText'

// loaded only when it is drawn: Home carries none of the Logs module otherwise
const LearnedNotice = loadedPart(() => import('@/features/logs/LearnedNotice'), null)

/** The one freshness line Home keeps: a failed check of CISA's list, with why, how old the list shown is and the way to the feed
 *  settings. A fresh list says nothing here: the top bar's watch status says when it was checked and when the next check runs. */
function KevFailed() {
  const { t } = useTranslation('feeds')
  const kev = useFeedStatus().data?.kev
  const now = useMinute()
  // off, or never loaded with a reason: the board's notice says it, with the last try and the link (useKevNotice)
  if (!kev || kev.state !== 'loaded' || !kev.error) return null
  return (
    <p role="status" className="text-meta text-danger [overflow-wrap:anywhere]">
      {t('fresh.failed', { reason: kev.error, time: fmtWhen(kev.last_success, now) })}{' '}
      <Link to="/settings/feeds#feed-cisa-kev" className="link">{t('fresh.openFeeds')}</Link>
    </p>
  )
}

/** The time, a minute at a time: "10:54" becomes "17 Nov 2026, 10:54" after midnight without waiting for a refetch. */
function useMinute() {
  const [now, setNow] = useState(() => new Date())
  useEffect(() => {
    const id = setInterval(() => setNow(new Date()), 60_000)
    return () => clearInterval(id)
  }, [])
  return now
}

/** The sentence that replaces a count or an empty table while the CISA list is off or has never loaded; null when there is nothing to say. */
function useKevNotice() {
  const { t } = useTranslation('feeds')
  const status = useFeedStatus()
  // A box that has never fetched answers generated_at = 1970-01-01 (the contract has no null there): Home says "no data yet" instead.
  const never = !!status.data && new Date(status.data.generated_at).getFullYear() < 2000
  const kev = status.data?.kev
  const link = <Link to="/settings/feeds" className="link">{t('home.kevSeeFeeds')}</Link>
  const notice = kev?.state === 'off' ? <>{t('home.kevOff')} {link}</>
    : kev?.state === 'never_loaded' && !(never && !kev.error) ? <>{t('home.kevNever', { reason: kev.error ?? t('home.kevNoAttempt') })}{kev.checked_at ? ` ${t('fresh.lastTried', { time: fmtWhen(kev.checked_at), count: kev.interval_hours })}` : ''} {link}</> : null
  // What Home's headline says instead of "nothing exploited": the notice, or, on a box that has never fetched, that nothing was fetched yet.
  const noClaim = notice ?? (never ? <>{t('home.kevNoData')} {link}</> : null)
  return { never, notice, noClaim }
}

type HotWindow = '24h' | '7d'

/** One product newly on the exploited list: the board's row (in the window) and, when there is one, this week's question about it
 *  ("Do you have it?"), merged on the product's key. A question whose product is not on the board in the window is a row of its own. */
type NewRow = {
  key: string; display: string; raw: string | null; cves: HotRow['cves'] | { cve: string }[]; added: string
  epss: number | null; delta: number | null; template: boolean; ransomware: boolean; youHave: YouHave | null | undefined; ask: WeeklyItem | null
}

/** The product a weekly question is about. The question carries only its sentence ("VMware ESXi hypervisor has a vulnerability …")
 *  and the product's key ("vmware|esxi"); the sentence starts with the product's display name. */
function askProduct(i: WeeklyItem) {
  return i.text.match(/^(.+?) has a vulnerability/)?.[1] ?? i.key.replace('|', ' ')
}

/** Whether a day (YYYY-MM-DD, UTC) is inside the last `hours`: the board's own rule, a day counts until its last second. */
function dayInWindow(date: string, hours: number, now = Date.now()) {
  const start = Date.parse(date)
  return !Number.isNaN(start) && start + 86_400_000 - 1000 >= now - hours * 3_600_000 && start <= now
}

/** `askHours`: the window a question that is not on the board must fall in to stand on its own (the 24 hours view is a subset of the
 *  7 days view); null keeps every question of the week. */
function mergeRows(board: HotRow[], asks: WeeklyItem[], shown: ReadonlySet<string>, askHours: number | null = null): { rows: NewRow[]; above: number } {
  const byKey = new Map(asks.map((a) => [a.key, a]))
  let above = 0
  const rows: NewRow[] = []
  for (const r of board) {
    const ask = byKey.get(r.key) ?? null
    byKey.delete(r.key)
    // a CVE Home lists above as a fix is not news here: the fix list has it
    const cves = r.cves.filter((c) => !shown.has(c.cve))
    if (!cves.length) { above++; continue }
    rows.push({ key: r.key, display: r.display, raw: rawProductLine(r.display, r.vendor, r.product), cves, added: cves.map((c) => c.date_added).sort().at(-1)!,
      epss: r.max_epss, delta: r.max_epss_delta, template: r.has_template, ransomware: r.ransomware, youHave: r.you_have, ask })
  }
  for (const a of byKey.values()) {
    if (askHours !== null && !dayInWindow(a.date_added, askHours)) continue
    if (shown.has(a.cve)) { above++; continue }
    rows.push({ key: a.key, display: askProduct(a), raw: null, cves: [{ cve: a.cve }], added: a.date_added, epss: null, delta: null, template: false, ransomware: false, youHave: undefined, ask: a })
  }
  return { rows, above }
}

/**
 * Which of the three groups a product falls in, from what the box says and nothing else:
 *   yours  Vedette found it on a device (the inventory's Yes or Maybe), or you said you have it;
 *   ask    Vedette did not find it and asks this week's question: software scans and agents cannot see (a web app, a plugin, an
 *          appliance) may still run here;
 *   no     not on your devices, by the inventory, or by your answer "Not relevant";
 *   off    the inventory is off, or knows no device yet, so Vedette cannot tell.
 */
type Group = 'yours' | 'ask' | 'no' | 'off'
function groupOf(r: NewRow, noDevices: boolean): Group {
  if (r.youHave === 'yes' || r.youHave === 'maybe' || r.ask?.answer === 'have') return 'yours'
  if (r.ask && r.ask.answer === null) return 'ask'
  if (r.ask?.answer === 'not_relevant') return 'no'
  // the inventory is off, or knows no device yet: "not on your devices" would be a guess
  return r.youHave === null || noDevices ? 'off' : 'no'
}
const GROUPS: Group[] = ['yours', 'ask', 'no', 'off']

/** "Do you run this?": the two answers. */
function Answer({ ask }: { ask: WeeklyItem }) {
  const { t } = useTranslation('feeds')
  const answer = useAnswerWeekly()
  const canAct = useCan('operator')
  const navigate = useNavigate()
  // with the inventory on, the box adds the product as a device declared by hand on the first "I have this" (the only one this row
  // offers: the question is still open); with it off it keeps the answer and adds the device once the inventory is back
  const inventoryOn = useFeedStatus().data?.inventory_on
  const send = (e: MouseEvent, a: 'have' | 'not_relevant') => {
    e.stopPropagation()
    answer.mutate({ id: ask.id, answer: a }, {
      // Only what the box answered: the answer it now holds. Whether the CVE became a finding is decided by the match that follows,
      // so the toast says what is sure and leads to the place that shows the rest.
      onSuccess: (res) => {
        const held = res.items.find((i) => i.id === ask.id)?.answer
        if (held !== a) { toast.error(t('weekly.notSaved')); return }
        if (a === 'not_relevant') { toast.success(t('weekly.hiddenToast')); return }
        toast.success(t(inventoryOn === false ? 'weekly.addedToastNoInventory' : inventoryOn ? 'weekly.addedToastDevice' : 'weekly.addedToast', { product: askProduct(ask) }),
          { action: { label: t('weekly.seeCve', { cve: ask.cve }), onClick: () => void navigate(`/cve/${encodeURIComponent(ask.cve)}`) } })
      },
      onError: (err) => toast.error(errorText(err)),
    })
  }
  const busy = (a: string) => answer.isPending && answer.variables?.answer === a
  const title = canAct ? undefined : t('common:needRole', { role: t('common:role.operator') })
  return (
    <span className="flex gap-1.5 whitespace-nowrap">
      <Button size="sm" variant="secondary" disabled={!canAct || answer.isPending} busy={busy('have')} busyLabel={t('common:busy.adding')} title={title} onClick={(e) => send(e, 'have')}>{t('weekly.have')}</Button>
      <Button size="sm" variant="ghost" disabled={!canAct || answer.isPending} busy={busy('not_relevant')} busyLabel={t('common:busy.saving')} title={title} onClick={(e) => send(e, 'not_relevant')}>{t('weekly.notRelevant')}</Button>
    </span>
  )
}

/** What a row says it is beside its name: ransomware groups use it; Maybe (same vendor, maybe not the same product); you said so. */
function Badges({ r }: { r: NewRow }) {
  const { t } = useTranslation('feeds')
  return (
    <>
      {r.ransomware ? <Tag tone="danger" title={t('newx.ransomwareHint')}>{t('hot.col.ransomware')}</Tag> : null}
      {r.youHave === 'maybe' && r.ask?.answer !== 'have' ? <YouHaveCell value="maybe" /> : null}
      {r.ask?.answer === 'have' ? <Tag tone="ok" title={t('weekly.addedHint')}>{t('weekly.added')}</Tag> : null}
      {r.ask?.answer === 'not_relevant' ? <Tag>{t('weekly.saidNot')}</Tag> : null}
    </>
  )
}

/** The row's one action, by its group: the finding of a product found here, the two answers of a question; nothing otherwise. */
function Action({ r, group }: { r: NewRow; group: Group }) {
  const { t } = useTranslation('feeds')
  if (group === 'ask' && r.ask) return <Answer ask={r.ask} />
  if (group === 'yours' && r.youHave !== 'maybe') {
    return <TextLink to={`/findings?q=${encodeURIComponent(r.cves[0]!.cve)}`} className="whitespace-nowrap text-meta" onClick={(e) => e.stopPropagation()}>{t('newx.openFinding', { count: r.cves.length })}</TextLink>
  }
  return null
}

function Likelihood({ r }: { r: NewRow }) {
  const { t } = useTranslation('feeds')
  if (r.epss === null) return <span className="text-faint">–</span>
  return (
    <span className="inline-flex gap-1.5 whitespace-nowrap tabular-nums">{fmtPercent(r.epss)}{r.delta !== null && r.delta > 0.0005 ? <span className="text-caption text-warn">{t('hot.delta', { delta: fmtPercent(r.delta) })}</span> : null}</span>
  )
}

/** The order inside a group: Yes before Maybe, then the likeliest to be exploited, then the newest. */
const HAVE = { yes: 2, maybe: 1, no: 0 } as const
function rank(a: NewRow, b: NewRow) {
  const have = (r: NewRow) => (r.youHave ? HAVE[r.youHave] : 0)
  return have(b) - have(a) || (b.epss ?? -1) - (a.epss ?? -1) || b.added.localeCompare(a.added)
}

/** How many products Home shows; the rest are one click away. */
const HOME_ROWS = 6

/** One product, in the shared list row: its name (to the CVE page of its first CVE) and its tags; under it its CVEs, when it was
 *  added, how likely it is to be exploited and the scan check where one exists; on the right the group's one action. */
function NewRowItem({ r, group }: { r: NewRow; group: Group }) {
  const { t } = useTranslation('feeds')
  return (
    <ListRow title={r.display} to={`/cve/${encodeURIComponent(r.cves[0]!.cve)}`} badges={<Badges r={r} />}
      meta={[
        <CveList key="cves" items={r.cves} label={t('newx.cvesOf', { product: r.display })} first={3} />,
        <span key="when" className="flex flex-wrap gap-x-3">
          <span>{t('newx.addedOn', { when: whenOf(r.added).text })}</span>
          {r.epss !== null ? <span>{t('newx.epss')}: <Likelihood r={r} /></span> : null}
          {r.template ? (
            <Link to="/scans?tab=engines#engine-nuclei" title={t('newx.templateHint')} onClick={(e) => e.stopPropagation()}
              className="link inline-flex items-center gap-1"><Code aria-hidden className="size-3.5" />{t('newx.template')}</Link>
          ) : null}
        </span>,
      ]}
      actions={<Action r={r} group={group} />} />
  )
}

/** One group: its name and count, one line that says what it means (and why Vedette asks), then its rows. `fold`: closed until
 *  opened (Not on your devices). */
function NewGroup({ group, rows, total, noDevices, fold = false }: { group: Group; rows: NewRow[]; total?: number; noDevices: boolean; fold?: boolean }) {
  const { t } = useTranslation('feeds')
  const [open, setOpen] = useState(!fold)
  const id = useId()
  const n = total ?? rows.length
  if (!n) return null
  const title = t(`newx.group.${group}`)
  return (
    <section aria-label={title} data-group={group}>
      <div className="grid gap-0.5">
        <h3 className="flex items-center gap-1.5 text-sm font-semibold text-ink">
          {fold ? <ExpandToggle open={open} onToggle={() => setOpen((o) => !o)} controls={id}>{title}</ExpandToggle> : title}
          <span className="font-normal text-faint tabular-nums">{n.toLocaleString('en-US')}</span>
        </h3>
        <p className="text-meta text-muted">{t(`newx.groupLine.${group === 'off' && noDevices ? 'noDevices' : group}`)}</p>
      </div>
      <Collapse id={id} open={open} className="pt-2"><RowList boxed label={title}>{rows.map((r) => <NewRowItem key={r.key} r={r} group={group} />)}</RowList></Collapse>
    </section>
  )
}

/** Every product in its group, the search over the product and its CVE ids (the drawer). */
function AllGroups({ rows, noDevices, windowWords }: { rows: NewRow[]; noDevices: boolean; windowWords: string }) {
  const { t } = useTranslation('feeds')
  const [q, setQ] = useState('')
  const needle = q.trim().toLowerCase()
  const hit = needle ? rows.filter((r) => r.display.toLowerCase().includes(needle) || r.cves.some((c) => c.cve.toLowerCase().includes(needle))) : rows
  const by = (g: Group) => hit.filter((r) => groupOf(r, noDevices) === g).sort(rank)
  return (
    <div className="grid gap-6 p-4">
      <ListToolbar search={{ value: q, onChange: setQ, label: t('newx.search'), placeholder: t('newx.search') }} />
      {hit.length ? GROUPS.map((g) => <NewGroup key={g} group={g} rows={by(g)} noDevices={noDevices} fold={g === 'no' && !needle} />)
        : <EmptyState title={needle ? t('newx.noMatch') : t('hot.empty', { window: windowWords })} />}
    </div>
  )
}

/**
 * Newly exploited (S-FEED-1, S-FEED-2): the products newly on CISA's exploited list in the window, in three groups that say what
 * Vedette knows: on your devices (found, with the way to the finding), "Do you run these?" (Vedette cannot see this kind of software,
 * so it asks, with the two answers), and not on your devices (folded). Home shows the few that matter, found ones first, then the
 * questions; "See all" opens every product, grouped the same way, with a search, in the drawer.
 */
function NewlyExploited({ noDevices, shown }: { noDevices: boolean; shown: ReadonlySet<string> }) {
  const { t } = useTranslation('feeds')
  const [win, setWin] = useState<HotWindow>('7d')
  const [all, setAll] = useState(false)
  const { notice } = useKevNotice()
  const hot = useHot(win)
  const weekly = useWeekly()
  const windowWords = win === '24h' ? t('hot.24h') : t('hot.7d')
  return (
    <Section id="hot" title={t('hot.title')} description={t('newx.description')} info={t('newx.info')} stories={['S-FEED-1', 'S-FEED-2']}
      actions={<Segmented label={t('hot.window')} value={win} onChange={setWin} options={[{ value: '24h', label: t('hot.24h') }, { value: '7d', label: t('hot.7d') }]} />}>
      <QueryState query={hot}>
        {(d) => {
          const merged = mergeRows(d.rows, weekly.data?.items ?? [], shown, win === '24h' ? 24 : null)
          const rows = merged.rows
          const yours = rows.filter((r) => groupOf(r, noDevices) === 'yours').sort(rank)
          const asks = rows.filter((r) => groupOf(r, noDevices) === 'ask').sort(rank)
          const topYours = yours.slice(0, HOME_ROWS)
          const topAsks = asks.slice(0, HOME_ROWS - topYours.length)
          const rest = rows.length - topYours.length - topAsks.length
          const boardEmpty = d.rows.length === 0
          if (notice && boardEmpty) return <Notice tone="warn" title={t('newx.noList')}>{notice}</Notice>
          return (
            <div className="grid gap-4">
              <KevFailed />
              {boardEmpty ? (
                <p role="status" className="text-sm text-muted">
                  {t('hot.empty', { window: windowWords })}{d.latest ? ` ${t('hot.emptyLatest', { date: fmtDate(d.latest.date_added), product: d.latest.display })}` : ''}
                </p>
              ) : !rows.length ? <p className="text-sm text-muted">{t('newx.allAbove')}</p>
                : !topYours.length && !topAsks.length ? <p className="text-sm text-muted">{t('newx.noneYours', { count: rows.length })}</p> : null}
              <NewGroup group="yours" rows={topYours} total={yours.length} noDevices={noDevices} />
              <NewGroup group="ask" rows={topAsks} total={asks.length} noDevices={noDevices} />
              {rest > 0 || (merged.above > 0 && rows.length) ? (
                <p className="flex flex-wrap items-center gap-x-4 gap-y-1 text-meta text-faint">
                  {rest > 0 ? <TextAction onClick={() => setAll(true)}>{t('newx.seeAll', { count: rows.length })}</TextAction> : null}
                  {merged.above > 0 && rows.length ? <span>{t('newx.above', { count: merged.above })}</span> : null}
                </p>
              ) : null}
              <Drawer open={all} onOpenChange={setAll} title={t('hot.title')} label={t('hot.title')}
                meta={<span className="text-meta text-muted">{t('newx.allLine', { count: rows.length, window: windowWords })}</span>}>
                <AllGroups rows={rows} noDevices={noDevices} windowWords={windowWords} />
              </Drawer>
            </div>
          )
        }}
      </QueryState>
    </Section>
  )
}

export default function HomePage() {
  const findingsOn = useModuleEnabled('findings')
  const summary = useHome(findingsOn === true)
  const { noClaim } = useKevNotice()
  const s = summary.data
  // the CVEs Home's headline and "After that" list as fixes (the public targets' among them): the board does not name them again
  const shown = new Set((s?.first ?? []).flatMap((f) => f.block.findings.map((x) => x.cve)))
  return (
    <>
      <HomeDashboard kevNotice={noClaim} notices={<><LearnedNotice /><AiBudgetPrompt /></>} prompts={<AlertChannelPrompt />} />
      <NewlyExploited noDevices={s ? s.devices.total <= 1 : false} shown={shown} />
    </>
  )
}
