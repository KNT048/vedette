import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { CircleCheck } from 'lucide-react'
import { Card } from '@/components/common/Card'
import { ListRow, RowList } from '@/components/common/ListParts'
import { Section } from '@/components/common/PageHeader'
import { QueryState } from '@/components/common/States'
import { Tag, type TagTone } from '@/components/common/Tag'
import { TextLink } from '@/components/common/TextLink'
import { dayOf, fmtAgo, fmtDateTime, fmtTime, fmtWeekdayDay, fmtWhen } from '@/lib/format'
import { useNow } from '@/lib/useNow'
import { useCan } from '@/lib/session'
import { cn } from '@/lib/utils'
import { span } from './ScannersNow'
import { runMoves, useRunList, useScopeCost } from './api'
import { SetupFix } from './EnginesTab'
import { runHref, runsHref } from './places'
import { ScannersNow } from './ScannersNow'
import { RunStateChip, useKindLabel, useStartedBy } from './RunParts'
import type { Engine, EngineId, PlanItem, Scanning } from './types'

// The first tab of Scans: what needs the admin, what runs now, what the scan window runs and in what order, and the
// last runs. The order is the box's (sensor-active INV-27/INV-29 and the schedules of scan and exposure): inside each window the
// devices never checked come first (at most 25), then one SNMP round, then the discovery sweep, then the devices waiting for their
// check and the weekly all-ports scans; the vulnerability checks and the public scans start on their own schedules inside the window.

const STATE_TONE: Record<Engine['state'], TagTone> = { off: 'neutral', needs_setup: 'warn', starting: 'accent', ready: 'ok', running: 'accent', error: 'danger', unavailable: 'neutral' }

/** "Every day", "Mon–Fri", "Mon, Wed, Fri": the days the window starts. */
export function useDaysLabel() {
  const { t } = useTranslation(['scanning', 'scan'])
  return (days: number[]): string => {
    const d = [...new Set(days)].sort((a, b) => a - b)
    if (d.length === 7) return t('overview.everyDay')
    const run = d.length > 2 && d.every((x, i) => i === 0 || x === d[i - 1]! + 1)
    const day = (n: number) => t(`scan:days.${n}`)
    return run ? `${day(d[0]!)}–${day(d.at(-1)!)}` : d.map(day).join(', ')
  }
}

function StateTag({ e }: { e: Engine }) {
  const { t } = useTranslation('scanning')
  return <Tag tone={STATE_TONE[e.state]}>{t(`state.${e.state}`)}</Tag>
}

/** One thing the admin has to do: what, why, and the fix where it is (a dialog or the exact place). */
type Todo = { key: string; title: string; why?: string | null; fix?: ReactNode; tone: TagTone; tag: string }

function NeedsYou({ d }: { d: Scanning }) {
  const { t } = useTranslation('scanning')
  const admin = useCan('admin')
  const s = d.safety
  const ranges = s.scope.lan_ranges
  const cost = useScopeCost({ lan_ranges: ranges, exclusions: s.exclusions.slice(0, 400), window: { days: s.window.days, from: s.window.from, to: s.window.to }, packets_per_s: s.speed.packets_per_s }, ranges.length > 0).data
  // nobody turned scanning on yet: no active scan leaves the box; no network only means no sweep finds new devices (the included ones are still scanned)
  const scopeMissing = !s.scope.confirmed_at
  const todos: Todo[] = []
  if (scopeMissing) {
    todos.push({ key: 'scope', tone: 'warn', tag: t('overview.todo.blocks'), title: t('overview.todo.scanningOff'),
      why: t('overview.todo.scanningOffWhy'), fix: admin ? <TextLink to="/scans?tab=engines#engine-nmap-discovery-switch">{t('scanNow.turnOnDiscovery')}</TextLink> : null })
  }
  if (ranges.length === 0) {
    todos.push({ key: 'networks', tone: 'neutral', tag: t('overview.todo.check'), title: t('overview.todo.addScope'), why: t('overview.todo.noNetworkWhy'),
      fix: admin ? <TextLink to="/scans?tab=policy#range-input">{t('overview.todo.addScopeButton')}</TextLink> : null })
  }
  for (const e of d.engines) {
    // until scanning is turned on every engine of the LAN waits for it: that row says it once
    if (scopeMissing && (e.module === 'sensor-active' || e.id === 'nuclei') && e.state === 'needs_setup') continue
    if (e.state === 'needs_setup') todos.push({ key: e.id, tone: 'warn', tag: t('state.needs_setup'), title: t(`engines.${e.id}.name`), why: e.reason, fix: <SetupFix e={e} d={d} /> })
    if (e.state === 'error') todos.push({ key: e.id, tone: 'danger', tag: t('state.error'), title: t(`engines.${e.id}.name`), why: e.reason, fix: <TextLink to={`/scans?tab=engines#${e.id}`}>{t('overview.todo.openEngine')}</TextLink> })
  }
  if (cost && cost.addresses > 0 && !cost.fits_window) {
    todos.push({ key: 'cost', tone: cost.fits_week ? 'neutral' : 'danger', tag: t(cost.fits_week ? 'overview.todo.check' : 'overview.todo.blocks'),
      title: t('overview.todo.nights', { count: cost.windows }), why: t('overview.todo.nightsWhy', { addresses: cost.addresses.toLocaleString('en-US') }),
      fix: <TextLink to="/scans?tab=policy#speed">{t('overview.todo.nightsFix')}</TextLink> })
  }
  if (s.fragile.devices > 0) {
    todos.push({ key: 'fragile', tone: 'neutral', tag: t('overview.todo.check'), title: t('overview.todo.fragile', { count: s.fragile.devices }), why: t('overview.todo.fragileWhy'),
      fix: <TextLink to="/devices?show=fragile">{t('overview.todo.fragileFix')}</TextLink> })
  }
  const isReview = (x: Todo) => x.key === 'fragile' || x.key === 'networks'
  const work = todos.filter((x) => !isReview(x))
  const review = todos.filter(isReview)
  const rows = (list: Todo[], label: string) => (
    <RowList boxed label={label}>
      {list.map((x) => <ListRow key={x.key} testId={`todo-${x.key}`} title={x.title} badges={<Tag tone={x.tone}>{x.tag}</Tag>} meta={[x.why]} actions={x.fix ?? undefined} />)}
    </RowList>
  )
  return (
    <Section id="needs-you" title={t('overview.needsTitle')} description={work.length && !admin ? t('overview.needsAdmin') : undefined}>
      <div className="grid gap-3">
        {work.length ? rows(work, t('overview.needsTitle'))
          : <p className="flex items-center gap-2 text-sm text-muted"><CircleCheck aria-hidden className="size-4 text-ok" />{t('overview.nothingNeeded')}</p>}
        {review.length ? rows(review, t('overview.reviewTitle')) : null}
      </div>
    </Section>
  )
}

const UNIT = { sweep: 'addresses', external: 'targets' } as const

/** What the box says of a step tonight: "≈ 22:05 · about 30 min · 28 devices". A part it cannot tell (null) is left out. */
function PlanLine({ item }: { item: PlanItem }) {
  const { t } = useTranslation('scanning')
  const parts: ReactNode[] = []
  if (item.est_start_at) parts.push(<span key="at" title={fmtDateTime(item.est_start_at)}>{t('overview.plan.at', { time: fmtTime(item.est_start_at) })}</span>)
  if (item.est_minutes !== null) parts.push(<span key="min">{t('overview.plan.minutes', { d: span(t, item.est_minutes) })}</span>)
  parts.push(<span key="n">{t(`overview.plan.${UNIT[item.step as keyof typeof UNIT] ?? 'devices'}`, { count: item.devices })}</span>)
  return (
    <p className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-meta tabular-nums text-ink">
      {parts.flatMap((x, i) => (i ? [<span key={`s${i}`} aria-hidden className="text-faint">·</span>, x] : [x]))}
      {item.gives_way ? <Tag tone="neutral">{t('overview.plan.givesWay')}</Tag> : null}
    </p>
  )
}

/** One step of the window, numbered in the order the box runs it. */
function Step({ n, title, what, e, last = true, next, plan, extra }: { n: number; title: string; what: string; e?: Engine; last?: boolean; next?: string | null
  /** The box's plan for tonight: undefined when no window is set (the card stays as it was), null when the step has nothing to do. */
  plan?: PlanItem | null; extra?: PlanItem | null }) {
  const { t } = useTranslation('scanning')
  const off = !!e && !e.enabled
  const lr = e?.enabled && last ? e.last_run : null
  return (
    <li className="grid grid-cols-[1.5rem_minmax(0,1fr)] gap-x-3 px-4 py-3 sm:px-5">
      <span aria-hidden className={cn('mt-px grid size-6 place-items-center rounded-full text-caption font-semibold tabular-nums ring-1 ring-inset', off ? 'text-faint ring-rule' : 'bg-accent-soft text-accent ring-accent/25')}>{n}</span>
      <div className="grid min-w-0 gap-0.5">
        <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
          <span className="flex min-w-0 flex-wrap items-center gap-2">
            <span className={cn('text-sm font-medium', off ? 'text-muted' : 'text-ink')}>{title}</span>
            {e ? <StateTag e={e} /> : null}
          </span>
          {e ? <span className="text-meta text-faint">{t(`engines.${e.id}.name`)}</span> : null}
        </div>
        <p className="text-meta text-muted">{what}</p>
        {plan ? <PlanLine item={plan} /> : null}
        {extra ? (
          <p className="flex flex-wrap items-center gap-x-1.5 text-meta tabular-nums text-ink">
            <span>{t('overview.plan.weekly', { count: extra.devices })}{extra.est_minutes !== null ? `, ${t('overview.plan.minutes', { d: span(t, extra.est_minutes) })}` : ''}</span>
            {extra.gives_way ? <Tag tone="neutral">{t('overview.plan.givesWay')}</Tag> : null}
          </p>
        ) : null}
        {plan === null && !extra ? <p className="text-meta text-muted">{t('overview.plan.nothing')}</p> : null}
        {lr || next ? (
          <p className="flex flex-wrap gap-x-4 gap-y-0.5 text-meta text-faint">
            {lr ? <span title={fmtDateTime(lr.at)}>{t(`overview.last.${lr.outcome}`, { when: fmtAgo(lr.at) })}: {lr.text}</span> : null}
            {next ? <span>{t('overview.next', { when: fmtWhen(next) })}</span> : null}
          </p>
        ) : null}
      </div>
    </li>
  )
}

function WindowOrder({ d }: { d: Scanning }) {
  const { t } = useTranslation('scanning')
  const admin = useCan('admin')
  const days = useDaysLabel()
  const e = (id: EngineId) => d.engines.find((x) => x.id === id)
  const w = d.safety.window
  const disc = e('nmap-discovery')
  const always = (['passive', 'osquery', 'wazuh', 'honeypot'] as const).map(e).filter((x): x is Engine => !!x)
  const ext = [e('zap'), e('openvas')].filter((x): x is Engine => !!x)
  // the public scans have two engines: the step reads as on while either is, and names both
  const extOn = ext.find((x) => x.enabled) ?? ext[0]
  // the box's plan for the next window: a step it leaves out has nothing to do; with no plan (no window set) the card is as it was
  const plan = d.plan
  const item = (k: PlanItem['step']) => (plan ? plan.items.find((i) => i.step === k) ?? null : undefined)
  const checks = item('checks')
  const weekly = item('weekly_full') ?? null
  const now = useNow()
  const nextDay = plan && dayOf(plan.window_from_at) !== dayOf(new Date(now).toISOString())
  // the safe checks' own schedule: with a plan, a run inside the planned window is already told by the plan (its time, or that it has
  // nothing to do), so only a later one is named
  const nuclei = e('nuclei')
  const vulnAt = nuclei?.enabled ? nuclei.next_run_at : null
  const vulnNext = vulnAt && plan && Date.parse(vulnAt) < Date.parse(plan.window_to_at) ? null : vulnAt
  return (
    <Section id="window-order" title={t('overview.orderTitle')} description={t('overview.orderDescription')}
      actions={admin ? <TextLink to="/scans?tab=policy#window" className="text-meta">{t('overview.changeWindow')}</TextLink> : null}>
      <Card flush>
        <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1 rounded-t-lg border-b border-rule bg-subtle px-4 py-2.5 sm:px-5">
          {plan && nextDay ? (
            <p className="text-sm text-ink">
              <span className="font-semibold">{t('overview.plan.nextWindow')}</span>
              <span className="mx-1.5 text-faint">·</span>
              <span className="tabular-nums">{fmtWeekdayDay(plan.window_from_at)}, {fmtTime(plan.window_from_at)} → {fmtTime(plan.window_to_at)}</span>
              <span className="ml-1.5 text-meta text-faint">{w.time_zone}</span>
            </p>
          ) : (
          <p className="text-sm text-ink">
            <span className="font-semibold">{days(w.days)}</span>
            <span className="mx-1.5 text-faint">·</span>
            <span className="tabular-nums">{w.from} → {w.to}</span>
            <span className="ml-1.5 text-meta text-faint">{w.time_zone}</span>
          </p>
          )}
        </div>
        {plan ? <p className="border-b border-rule px-4 py-2 text-meta text-muted sm:px-5">{t('overview.plan.rule')}</p> : null}
        {plan?.overruns ? <p role="status" className="border-b border-rule px-4 py-2 text-meta text-warn sm:px-5">{t('overview.plan.overruns')}</p> : null}
        <ol aria-label={t('overview.orderTitle')} className="divide-y divide-rule">
          <Step n={1} title={t('overview.step.first')} what={t('overview.step.firstWhat')} e={e('nmap-versions')} last={false} plan={item('first')} />
          <Step n={2} title={t('overview.step.snmp')} what={t('overview.step.snmpWhat')} e={e('snmp')} plan={item('snmp')} />
          <Step n={3} title={t('overview.step.sweep')} what={t('overview.step.sweepWhat')} e={disc} plan={item('sweep')} />
          <Step n={4} title={t('overview.step.checks')} what={t('overview.step.checksWhat')} e={e('nmap-versions')} plan={plan && !checks && weekly ? undefined : checks} extra={weekly} />
          <Step n={5} title={t('overview.step.vuln')} what={t('overview.step.vulnWhat')} e={e('nuclei')} next={vulnNext} plan={item('vuln')} />
          <Step n={6} title={t('overview.step.external')} what={t('overview.step.externalWhat')} e={extOn} last={false} plan={item('external')} />
        </ol>
        <div className="grid gap-1.5 rounded-b-lg border-t border-rule bg-subtle px-4 py-3 text-meta text-muted sm:px-5">
          <p><span className="font-medium text-ink">{t('overview.anyTime')}</span> {t('overview.anyTimeWhat')}</p>
          <p className="flex flex-wrap items-center gap-x-1.5 gap-y-1">
            <span className="font-medium text-ink">{t('overview.always')}</span>
            {always.map((x, i) => (
              <span key={x.id} className="inline-flex items-center gap-1.5">
                <span className="text-ink">{t(`engines.${x.id}.name`)}</span>
                <span className="text-faint">({t(`state.${x.state}`).toLowerCase()})</span>
                {i < always.length - 1 ? <span aria-hidden className="text-faint">·</span> : null}
              </span>
            ))}
          </p>
        </div>
      </Card>
    </Section>
  )
}

// the runs going now are on the board above: this list is what ended (or waits), so a run is not named twice on the page
const RECENT = { q: '', kind: '', status: '', device: '', offset: 0, limit: 10 }

function RecentRuns() {
  const { t } = useTranslation('scanning')
  const q = useRunList(RECENT)
  const kind = useKindLabel()
  const by = useStartedBy()
  return (
    <Section id="recent" title={t('overview.recentTitle')} actions={<TextLink to={runsHref()} className="text-meta">{t('overview.allRuns')}</TextLink>}>
      <QueryState query={q}>
        {(l) => l.items.some((r) => !runMoves(r.status)) ? (
          <RowList boxed label={t('overview.recentTitle')}>
            {l.items.filter((r) => !runMoves(r.status)).slice(0, 5).map((r) => (
              <ListRow key={r.id} title={r.title} to={runHref(r.id, 'scans')} badges={<RunStateChip status={r.status} />}
                meta={[<span key="m">{kind(r.kind)} · {by(r)} · <span title={fmtDateTime(r.started_at ?? r.queued_at)}>{fmtAgo(r.started_at ?? r.queued_at)}</span></span>,
                  r.status === 'done' ? null : r.summary]} />
            ))}
          </RowList>
        ) : <p className="text-meta text-muted">{t('runs.empty')}</p>}
      </QueryState>
    </Section>
  )
}

export function Overview({ d }: { d: Scanning }) {
  return (
    <div className="grid gap-2">
      <NeedsYou d={d} />
      <ScannersNow />
      <WindowOrder d={d} />
      <RecentRuns />
    </div>
  )
}
