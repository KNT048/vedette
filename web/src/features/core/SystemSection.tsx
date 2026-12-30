import { useEffect, useRef, type ReactNode } from 'react'
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import type { TFunction } from 'i18next'
import { useQuery } from '@tanstack/react-query'
import { ChevronRight } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { PageHeader } from '@/components/common/PageHeader'
import { StateDot, type StateTone } from '@/components/common/StateDot'
import { Meter } from '@/components/common/Stat'
import { SkeletonRows } from '@/components/common/States'
import { api, ApiError } from '@/lib/api'
import { errorText } from '@/lib/errorText'
import { fmtAgo, fmtDateTime, fmtNumber } from '@/lib/format'
import { useModuleEnabled, useModules } from '@/lib/modules'
import { useCan } from '@/lib/session'
import { cn } from '@/lib/utils'
import { scopeOf } from '@/lib/v1'
import { useBoxStatus, useHealthProblems, useOsState, useRematch, useSpanStatus, useUpdates } from './api'
import { healthRowOf, levelTone } from './health'
import type { HealthProblem } from './types'
import { fmtBytes } from './util'

// System health: one row per thing that keeps the box working (its software, its operating system, the backups, the threat data,
// the matching, the network sensor, the disk), each with its state as a dot and words, the one fact that explains it and a link to
// where it is fixed. Disk, backup and matching come from the box's status, which every role reads; a row whose module is off is
// left out. The order: what breaks protection first.
// The problems are those the System log holds open, so the two pages never disagree: a row with one shows it, a problem no
// row stands for gets a row of its own, and the summary counts them apart from what a row only advises (an update waiting).

type Row = { id: string; name: string; tone: StateTone; state: string; detail?: ReactNode; to?: string; extra?: ReactNode; /** the exact time behind a relative one, on hover */ title?: string; /** one button beside the row's link */ action?: ReactNode }

/** The feed status the top bar reads (same request): the exploited list's last good pull. */
type FeedHealth = {
  sources: { name: string; fetched_at: string }[]
  kev?: { state: 'loaded' | 'never_loaded' | 'off'; error: string | null; last_success: string | null; checked_at: string | null; interval_hours: number }
}

const DAY = 86_400_000
const age = (iso: string | null | undefined) => (iso ? Date.now() - new Date(iso).getTime() : Infinity)
const SPAN_TONE = { off: 'off', ok: 'ok', own_only: 'warn', no_traffic: 'warn', no_link: 'warn', sensor_unreachable: 'danger' } as const

function useRows(): { rows: Row[]; loading: boolean } {
  const { t } = useTranslation('core')
  const feedsOn = useModuleEnabled('feeds') === true
  const findingsOn = useModuleEnabled('findings') === true
  const admin = useCan('admin')
  const mods = useModules()
  const updates = useUpdates()
  const os = useOsState()
  const status = useBoxStatus()
  const span = useSpanStatus()
  const rematch = useRematch()
  // an answer about one pass is gone once that pass has ended
  const wasRunning = useRef(false)
  const serverRunning = !!status.data?.match?.running
  useEffect(() => {
    if (wasRunning.current && !serverRunning) rematch.reset()
    wasRunning.current = serverRunning
  }, [serverRunning, rematch])
  const feeds = useQuery({ queryKey: ['feeds', 'status'], queryFn: () => api.get<FeedHealth>('/feeds/status'), enabled: feedsOn, staleTime: 60_000, retry: false })
  const rows: Row[] = []

  // Vedette itself: a withdrawn release, a failed check, a newer release, or up to date
  const u = updates.data
  if (u) {
    const sw = u.components.find((c) => c.kind === 'software') ?? u.components[0]
    const offer = u.available.find((a) => a.component === sw?.id) ?? u.available[0]
    const affected = u.advisories.filter((a) => a.status === 'affected').length
    const [tone, state]: [StateTone, string] = u.running_revoked ? ['danger', t('system.vedette.withdrawn')]
      : affected ? ['danger', t('system.vedette.advisory', { count: affected })]
        : u.last_check_error ? ['warn', t('system.vedette.checkFailed')]
          : offer ? ['warn', t('system.vedette.available', { version: offer.version })]
            : !u.check_enabled ? ['off', t('system.vedette.checksOff')]
              : ['ok', t('system.vedette.upToDate')]
    rows.push({ id: 'vedette', name: t('system.vedette.name'), tone, state, to: '/settings/updates',
      detail: [sw ? t('system.vedette.version', { version: sw.version }) : null, u.last_check ? t('system.vedette.checked', { ago: fmtAgo(u.last_check) }) : t('system.vedette.neverChecked')].filter(Boolean).join(' · ') })
  }

  // The operating system: security updates waiting, a restart it needs, or current
  const o = os.data
  if (o?.os) {
    const sec = o.pending.filter((p) => p.security).length
    const [tone, state]: [StateTone, string] = sec ? ['warn', t('system.os.security', { count: sec })]
      : o.reboot_required ? ['warn', t('system.os.reboot')]
        : o.pending.length ? ['off', t('system.os.other', { count: o.pending.length })]
          : ['ok', t('system.os.upToDate')]
    rows.push({ id: 'os', name: t('system.os.name'), tone, state, to: '/settings/updates?tab=os',
      detail: [o.os.name, t('system.os.up', { since: fmtAgo(o.os.booted_at) })].join(' · ') })
  }

  // Backups, from the box's status: the newest scheduled run that ended (failed, older than a week, or fine); none when no run ended
  const st = status.data
  if (st) {
    const last = st.scheduled_backup
    const [tone, state]: [StateTone, string] = !last ? ['warn', t('system.backup.none')]
      : !last.ok ? ['danger', t('system.backup.failed')]
        : age(last.last_at) > 7 * DAY ? ['warn', t('system.backup.old', { ago: fmtAgo(last.last_at) })]
          : ['ok', t('system.backup.last', { ago: fmtAgo(last.last_at) })]
    rows.push({ id: 'backup', name: t('system.backup.name'), tone, state, to: admin ? '/settings/data' : undefined,
      detail: last ? undefined : t('system.backup.noneDetail'), title: last ? fmtDateTime(last.last_at) : undefined })
  }

  // Threat data: the exploited list's last good pull
  const f = feedsOn ? feeds.data : undefined
  if (f) {
    const kev = f.kev
    const newest = kev?.last_success ?? f.sources.reduce<string | null>((m, s) => (!m || s.fetched_at > m ? s.fetched_at : m), null)
    const days = Math.floor(age(newest) / DAY)
    const [tone, state]: [StateTone, string] = kev?.state === 'off' ? ['off', t('system.feeds.off')]
      : kev?.state === 'never_loaded' || !newest ? ['warn', t('system.feeds.never')]
        : kev?.error ? ['warn', t('system.feeds.failed')]
          : days >= 3 ? ['warn', t('system.feeds.old', { count: days })]
            : ['ok', t('system.feeds.fresh')]
    rows.push({ id: 'feeds', name: t('system.feeds.name'), tone, state, to: '/settings/feeds',
      detail: kev?.error ? kev.error : newest ? t('system.feeds.detail', { ago: fmtAgo(kev?.checked_at ?? newest), count: f.sources.length }) : undefined })
  }

  // Matching: the last pass, from the box's status (the findings module off: no row). Rematch while a pass runs queues one request
  // that runs right after it; the row says so until that pass ends.
  if (findingsOn && st) {
    const at = st.match?.last_at
    const running = serverRunning || rematch.isPending
    const queued = serverRunning && !!st.match?.queued
    const late = age(at) > 3 * 3_600_000
    const eta = rematch.data?.queued ? rematch.data.estimate_seconds : 0
    rows.push({ id: 'match', name: t('system.match.name'), tone: running ? 'accent' : !at || late ? 'warn' : 'ok', to: admin ? '/settings/diagnostics' : undefined,
      state: running ? t('system.match.running') : !at ? t('system.match.never') : t(late ? 'system.match.late' : 'system.match.last', { ago: fmtAgo(at) }), title: at ? fmtDateTime(at) : undefined,
      detail: rematch.data?.waiting_data && !running ? t('system.match.waitingData') : queued ? (eta > 0 ? t('system.match.queuedEta', { n: Math.max(1, Math.round(eta / 60)) }) : t('system.match.queued'))
        : rematch.isError && !running ? t(rematch.error instanceof ApiError && rematch.error.code === 'not_started' ? 'system.match.notStarted' : 'system.match.failed') : undefined,
      action: admin ? <Button size="sm" disabled={queued} busy={rematch.isPending} busyLabel={t('common:busy.starting')} onClick={() => rematch.mutate(undefined, { onError: (e) => toast.error(errorText(e)) })}>{t('system.match.rematch')}</Button> : undefined })
  }

  // The network sensor (the mirror port)
  const s = span.data
  if (s) {
    rows.push({ id: 'sensor', name: t('system.sensor.name'), tone: SPAN_TONE[s.verdict], state: t(`network.span.verdict.${s.verdict}.title`), to: '/settings/network#span',
      detail: s.verdict === 'off' ? t('system.sensor.offDetail') : [s.interface, s.verdict === 'ok' || s.packets_per_s ? t('system.sensor.pps', { n: fmtNumber(s.packets_per_s) }) : null, s.other_macs ? t('system.sensor.macs', { count: s.other_macs, n: fmtNumber(s.other_macs) }) : null].filter(Boolean).join(' · ') })
  }

  // Disk space of the data directory
  const d = st?.disk
  if (d && d.total_bytes) {
    const share = d.free_bytes / d.total_bytes
    rows.push({ id: 'disk', name: t('system.disk.name'), tone: share < 0.1 ? 'danger' : share < 0.2 ? 'warn' : 'ok',
      state: t('system.disk.free', { free: fmtBytes(d.free_bytes), total: fmtBytes(d.total_bytes) }),
      extra: <Meter value={d.total_bytes - d.free_bytes} max={d.total_bytes} className="w-28" /> })
  }

  // Modules on
  const m = mods.data?.modules.filter((x) => scopeOf(x.id, x.enabled) !== 'hidden')
  if (m) {
    const on = m.filter((x) => x.enabled).length
    rows.push({ id: 'modules', name: t('system.modules.name'), tone: 'ok', state: t('system.modules.on', { on, total: m.length }), to: '/settings/modules' })
  }
  return { rows, loading: updates.isPending || mods.isPending }
}

const MORE_ROWS = 6

// How much a row asks of a person, the most first.
const RANK: Record<StateTone, number> = { danger: 0, warn: 1, accent: 2, ok: 3, off: 4 }

/** The rows with the open problems of the System log laid over them. `problems` comes most serious first. */
function withProblems(rows: Row[], problems: HealthProblem[], t: TFunction<'core'>): Row[] {
  const byRow = new Map<string, HealthProblem[]>()
  const alone: HealthProblem[] = []
  for (const p of problems) {
    const id = healthRowOf(p.code)
    const row = rows.find((r) => r.id === id)
    // A lesser problem never takes the place of a row's own worse warning: it gets a row of its own.
    if (row && !((row.tone === 'danger' || row.tone === 'warn') && RANK[levelTone(p.level)] > RANK[row.tone])) byRow.set(row.id, [...(byRow.get(row.id) ?? []), p])
    else alone.push(p)
  }
  const out = rows.map((r): Row => {
    const [worst, ...more] = byRow.get(r.id) ?? []
    if (!worst) return r // the same object: the summary tells these apart
    return { ...r, tone: levelTone(worst.level), state: worst.title, title: undefined, to: '/settings/log',
      detail: [worst.object, more.length ? t('system.more', { count: more.length }) : null].filter(Boolean).join(' · ') || r.detail }
  })
  for (const p of alone.slice(0, MORE_ROWS)) out.push({ id: `problem-${p.id}`, name: t(`log.area.${p.area}`), tone: levelTone(p.level), state: p.title, detail: p.object || undefined, to: '/settings/log' })
  if (alone.length > MORE_ROWS) out.push({ id: 'more', name: t('settings.log'), tone: 'warn', state: t('system.more', { count: alone.length - MORE_ROWS }), to: '/settings/log' })
  return out
}

/** One thing the box relies on: the dot and its state, its name, the fact that explains it and the way to it. */
function HealthRow({ r }: { r: Row }) {
  const { t } = useTranslation('core')
  const body = (
    <>
      <span className="grid min-w-0 flex-1 gap-0.5 @xl/page:grid-cols-[11rem_minmax(0,1fr)] @xl/page:items-baseline @xl/page:gap-4">
        <span className="text-sm font-medium text-ink">{r.name}</span>
        <span className="grid min-w-0 gap-0.5">
          <StateDot tone={r.tone} title={r.title} className="whitespace-normal">{r.state}</StateDot>
          {r.detail ? <span className="text-meta text-muted [overflow-wrap:anywhere]">{r.detail}</span> : null}
        </span>
      </span>
      {r.extra ? <span className="hidden @xl/page:block">{r.extra}</span> : null}
      {r.to ? <ChevronRight aria-hidden className="size-4 shrink-0 text-faint" /> : <span aria-hidden className="w-4" />}
    </>
  )
  const cls = 'flex min-h-14 items-center gap-4 px-4 py-3 sm:px-5'
  const link = r.to ? <Link to={r.to} aria-label={`${r.name}: ${r.state}. ${t('system.open')}`} className={cn(cls, 'min-w-0 flex-1 no-underline transition-colors duration-100 hover:bg-sunken focus-visible:-outline-offset-2')}>{body}</Link> : <div className={cn(cls, 'min-w-0 flex-1')}>{body}</div>
  return (
    <li data-health={r.id} data-tone={r.tone} className={r.action ? 'flex items-center' : undefined}>
      {link}
      {r.action ? <span className="shrink-0 pr-4 sm:pr-5">{r.action}</span> : null}
    </li>
  )
}

export default function SystemSection() {
  const { t } = useTranslation('core')
  const { rows: facts, loading } = useRows()
  const health = useHealthProblems({ state: 'open' }, { offset: 0, limit: 200 })
  const checked = !!health.data?.checked_at // before the first pass, and when the log cannot be read, the rows speak for themselves
  const rows = checked ? withProblems(facts, health.data!.items.filter((p) => p.alert), t) : facts
  const open = health.data?.open
  const problems = checked && open ? open.critical + open.high + open.medium + open.low : 0
  // what a row says by its own facts, with no problem in the log behind it
  const attention = (checked ? withProblems(facts, health.data!.items.filter((p) => p.alert), t).filter((r) => facts.includes(r)) : rows).filter((r) => r.tone === 'warn' || r.tone === 'danger').length
  const summary = [problems ? t('system.meta.problems', { count: problems }) : null, attention ? t('system.meta.attention', { count: attention }) : null].filter(Boolean).join(' ')
  // What needs a person first; the rest in the fixed order above
  const sorted = [...rows].sort((a, b) => Math.min(RANK[a.tone], 2) - Math.min(RANK[b.tone], 2))
  return (
    <>
      <PageHeader title={t('settings.system')} meta={loading ? t('system.meta.loading') : <>
        {summary || t('system.meta.ok')}{' '}
        {health.data?.checked_at ? <Link className="link" to="/settings/log">{t('log.meta.ran', { ago: fmtAgo(health.data.checked_at) })}</Link> : null}
      </>} stories={['S-CORE-1', 'S-CORE-2']} />
      {loading && !rows.length ? <SkeletonRows rows={6} columns={2} /> : (
        <ul aria-label={t('settings.system')} className="grid divide-y divide-rule overflow-hidden rounded-lg border border-rule bg-surface">
          {sorted.map((r) => <HealthRow key={r.id} r={r} />)}
        </ul>
      )}
    </>
  )
}
