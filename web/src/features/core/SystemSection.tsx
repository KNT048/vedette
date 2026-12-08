import type { ReactNode } from 'react'
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { useQuery } from '@tanstack/react-query'
import { ChevronRight } from 'lucide-react'
import { PageHeader } from '@/components/common/PageHeader'
import { StateDot, type StateTone } from '@/components/common/StateDot'
import { Meter } from '@/components/common/Stat'
import { SkeletonRows } from '@/components/common/States'
import { api } from '@/lib/api'
import { fmtAgo, fmtDateTime, fmtNumber } from '@/lib/format'
import { useModuleEnabled, useModules } from '@/lib/modules'
import { useCan } from '@/lib/session'
import { cn } from '@/lib/utils'
import { scopeOf } from '@/lib/v1'
import type { Coverage } from '@/features/findings/types'
import { useOsState, useSpanStatus, useUpdates } from './api'
import type { BoxBackups } from './types'
import { fmtBytes } from './util'

// System health: one row per thing that keeps the box working (its software, its operating system, the backups, the threat data,
// the matching, the network sensor, the disk), each with its state as a dot and words, the one fact that explains it and a link to
// where it is fixed. It reads only what the other sections already read; a row the person may not read, or whose module is off, is
// left out. The order: what breaks protection first.

type Row = { id: string; name: string; tone: StateTone; state: string; detail?: ReactNode; to?: string; extra?: ReactNode; /** the exact time behind a relative one, on hover */ title?: string }

/** The feed status the top bar reads (same request): the exploited list's last good pull. */
type FeedHealth = {
  sources: { name: string; fetched_at: string }[]
  kev?: { state: 'loaded' | 'never_loaded' | 'off'; error: string | null; last_success: string | null; checked_at: string | null; interval_hours: number }
}
type LogsDisk = { disk_free_bytes: number | null; disk_total_bytes: number | null }

const DAY = 86_400_000
const age = (iso: string | null | undefined) => (iso ? Date.now() - new Date(iso).getTime() : Infinity)
const SPAN_TONE = { off: 'off', ok: 'ok', own_only: 'warn', no_traffic: 'warn', no_link: 'warn', sensor_unreachable: 'danger' } as const

function useRows(): { rows: Row[]; loading: boolean } {
  const { t } = useTranslation('core')
  const admin = useCan('admin')
  const feedsOn = useModuleEnabled('feeds') === true
  const findingsOn = useModuleEnabled('findings') === true
  const logsOn = useModuleEnabled('logs') === true
  const mods = useModules()
  const updates = useUpdates()
  const os = useOsState()
  const backups = useQuery({ queryKey: ['core', 'backups'], queryFn: () => api.get<BoxBackups>('/core/data/backups'), enabled: admin, retry: false })
  const span = useSpanStatus()
  const feeds = useQuery({ queryKey: ['feeds', 'status'], queryFn: () => api.get<FeedHealth>('/feeds/status'), enabled: feedsOn, staleTime: 60_000, retry: false })
  const coverage = useQuery({ queryKey: ['findings', 'coverage'], queryFn: () => api.get<Coverage>('/findings/coverage'), enabled: findingsOn && admin, staleTime: 60_000, retry: false })
  const disk = useQuery({ queryKey: ['logs', 'sources'], queryFn: () => api.get<LogsDisk>('/logs/sources'), enabled: logsOn, staleTime: 60_000, retry: false })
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

  // Backups (an administrator reads them): a failed scheduled run, none at all, the newest older than a week, or fine
  const b = admin ? backups.data : undefined
  if (b) {
    const newest = b.backups[0]
    const [tone, state]: [StateTone, string] = b.scheduled.failure ? ['danger', t('system.backup.failed')]
      : !newest ? ['warn', t('system.backup.none')]
        : age(newest.created_at) > 7 * DAY ? ['warn', t('system.backup.old', { ago: fmtAgo(newest.created_at) })]
          : ['ok', t('system.backup.last', { ago: fmtAgo(newest.created_at) })]
    rows.push({ id: 'backup', name: t('system.backup.name'), tone, state, to: '/settings/data',
      detail: b.scheduled.failure ? b.scheduled.failure.reason
        : newest ? t('system.backup.detail', { count: b.backups.length, size: fmtBytes(newest.size) }) : t('system.backup.noneDetail'),
      title: newest ? fmtDateTime(newest.created_at) : undefined })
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

  // Matching (an administrator reads the last pass)
  const c = findingsOn && admin ? coverage.data : undefined
  if (c) {
    const late = age(c.at) > 3 * 3_600_000
    rows.push({ id: 'match', name: t('system.match.name'), tone: !c.at ? 'warn' : late ? 'warn' : 'ok', to: '/settings/diagnostics',
      state: !c.at ? t('system.match.never') : t(late ? 'system.match.late' : 'system.match.last', { ago: fmtAgo(c.at) }),
      detail: c.at ? t('system.match.detail', { devices: fmtNumber(c.devices), lines: fmtNumber(c.lines) }) : undefined })
  }

  // The network sensor (the mirror port)
  const s = span.data
  if (s) {
    rows.push({ id: 'sensor', name: t('system.sensor.name'), tone: SPAN_TONE[s.verdict], state: t(`network.span.verdict.${s.verdict}.title`), to: '/settings/network#span',
      detail: s.verdict === 'off' ? t('system.sensor.offDetail') : [s.interface, s.verdict === 'ok' || s.packets_per_s ? t('system.sensor.pps', { n: fmtNumber(s.packets_per_s) }) : null, s.other_macs ? t('system.sensor.macs', { count: s.other_macs, n: fmtNumber(s.other_macs) }) : null].filter(Boolean).join(' · ') })
  }

  // Disk space of the data directory (the logs module reads it)
  const d = logsOn ? disk.data : undefined
  if (d && d.disk_free_bytes !== null && d.disk_total_bytes) {
    const share = d.disk_free_bytes / d.disk_total_bytes
    rows.push({ id: 'disk', name: t('system.disk.name'), tone: share < 0.1 ? 'danger' : share < 0.2 ? 'warn' : 'ok',
      state: t('system.disk.free', { free: fmtBytes(d.disk_free_bytes), total: fmtBytes(d.disk_total_bytes) }),
      extra: <Meter value={d.disk_total_bytes - d.disk_free_bytes} max={d.disk_total_bytes} className="w-28" /> })
  }

  // Modules on
  const m = mods.data?.modules.filter((x) => scopeOf(x.id, x.enabled) !== 'hidden')
  if (m) {
    const on = m.filter((x) => x.enabled).length
    rows.push({ id: 'modules', name: t('system.modules.name'), tone: 'ok', state: t('system.modules.on', { on, total: m.length }), to: '/settings/modules' })
  }
  return { rows, loading: updates.isPending || mods.isPending }
}

/** One thing the box relies on: the dot and its state, its name, the fact that explains it and the way to it. */
function HealthRow({ r }: { r: Row }) {
  const { t } = useTranslation('core')
  const body = (
    <>
      <span className="grid min-w-0 flex-1 gap-0.5 sm:grid-cols-[11rem_minmax(0,1fr)] sm:items-baseline sm:gap-4">
        <span className="text-sm font-medium text-ink">{r.name}</span>
        <span className="grid min-w-0 gap-0.5">
          <StateDot tone={r.tone} title={r.title} className="whitespace-normal">{r.state}</StateDot>
          {r.detail ? <span className="text-meta text-muted [overflow-wrap:anywhere]">{r.detail}</span> : null}
        </span>
      </span>
      {r.extra ? <span className="hidden sm:block">{r.extra}</span> : null}
      {r.to ? <ChevronRight aria-hidden className="size-4 shrink-0 text-faint" /> : <span aria-hidden className="w-4" />}
    </>
  )
  const cls = 'flex min-h-14 items-center gap-4 px-4 py-3 sm:px-5'
  return (
    <li data-health={r.id} data-tone={r.tone}>
      {r.to ? <Link to={r.to} aria-label={`${r.name}: ${r.state}. ${t('system.open')}`} className={cn(cls, 'no-underline transition-colors duration-100 hover:bg-sunken focus-visible:-outline-offset-2')}>{body}</Link> : <div className={cls}>{body}</div>}
    </li>
  )
}

export default function SystemSection() {
  const { t } = useTranslation('core')
  const { rows, loading } = useRows()
  const attention = rows.filter((r) => r.tone === 'warn' || r.tone === 'danger').length
  const order: Record<StateTone, number> = { danger: 0, warn: 1, accent: 2, ok: 3, off: 4 }
  // What needs a person first; the rest in the fixed order above
  const sorted = [...rows].sort((a, b) => Math.min(order[a.tone], 2) - Math.min(order[b.tone], 2))
  return (
    <>
      <PageHeader title={t('settings.system')} meta={loading ? t('system.meta.loading') : attention ? t('system.meta.attention', { count: attention }) : t('system.meta.ok')} stories={['S-CORE-1', 'S-CORE-2']} />
      {loading && !rows.length ? <SkeletonRows rows={6} columns={2} /> : (
        <ul aria-label={t('settings.system')} className="grid divide-y divide-rule overflow-hidden rounded-lg border border-rule bg-surface">
          {sorted.map((r) => <HealthRow key={r.id} r={r} />)}
        </ul>
      )}
    </>
  )
}
