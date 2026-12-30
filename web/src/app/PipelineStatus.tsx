import { useState, type ReactNode } from 'react'
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { useQuery } from '@tanstack/react-query'
import { Popover } from 'radix-ui'
import { Check, ChevronDown } from 'lucide-react'
import { api } from '@/lib/api'
import { fmtDateTime, fmtRelative } from '@/lib/format'
import { useModuleEnabled } from '@/lib/modules'
import { cn } from '@/lib/utils'
import { useBoxStatus } from '@/features/core/api'
import { useSeenAction } from '@/features/notify/api'
import { Button } from '@/components/ui/button'
import { useCan } from '@/lib/session'
import type { Overview } from '@/features/findings/types'

type FeedHealth = {
  generated_at: string
  sources: { name: string; fetched_at: string }[]
  kev?: { state: 'loaded' | 'never_loaded' | 'off'; error: string | null; last_success: string | null; checked_at: string | null; interval_hours: number }
}
type Tone = 'ok' | 'warn' | 'off'

/** When the next pull is due: the last check plus the interval. */
function nextAt(checked: string | null | undefined, hours: number | undefined): string | null {
  if (!checked || !hours) return null
  return new Date(new Date(checked).getTime() + hours * 3_600_000).toISOString()
}

/**
 * How the box keeps watch, in the top bar: a chip that says whether the threat data is fresh (green when the exploited list loaded
 * recently, amber when it is off, failing, never loaded, 3 days old, or an alert failed this week and nobody marked it as seen). It opens three plain lines, the
 * steps the box runs on its own: the threat data it pulls every hour, the devices it matches against it (every hour, and a changed
 * device at once), and the alerts it sent. Nothing while the feed state loads, when the box does not answer it, or when the feeds
 * module is off.
 */
export function PipelineStatus() {
  const { t } = useTranslation(['common', 'notify'])
  const feedsOn = useModuleEnabled('feeds')
  const findingsOn = useModuleEnabled('findings')
  const [open, setOpen] = useState(false)
  const feeds = useQuery({ queryKey: ['feeds', 'status'], queryFn: () => api.get<FeedHealth>('/feeds/status'), enabled: feedsOn === true, staleTime: 60_000, retry: false })
  // The overview the menu's marks and Home read (same key, one request); the last match pass from the box's status, for every role, once open
  const overview = useQuery({ queryKey: ['findings', 'model', 'overview'], queryFn: () => api.get<Overview>('/findings/overview'), enabled: findingsOn === true, staleTime: 60_000, retry: false })
  const status = useBoxStatus(findingsOn === true && open)
  const canMark = useCan('operator')
  const { mark, run } = useSeenAction()
  const d = feeds.data
  if (!feedsOn || !d) return null

  const kev = d.kev
  const newest = kev?.last_success ?? d.sources.reduce<string | null>((m, s) => (!m || s.fetched_at > m ? s.fetched_at : m), null)
  const days = newest ? Math.floor((Date.now() - new Date(newest).getTime()) / 86_400_000) : null
  const state = kev?.state === 'off' ? 'off' : kev?.state === 'never_loaded' || !newest ? 'never' : kev?.error ? 'failed' : days !== null && days >= 3 ? 'old' : 'ok'
  const alerts = overview.data?.alerts
  const failed = alerts?.failed ?? 0
  const seen = alerts?.seen ?? 0
  const chipTone: Tone = state === 'ok' && failed === 0 ? 'ok' : 'warn'
  const chip = state === 'ok' && failed > 0 ? t('layout.fresh.alertsFailed', { count: failed }) : t(`layout.fresh.${state}`, { count: days ?? 0 })

  // "just now" for the last minute ("Checked now" reads as an order)
  const ago = (iso: string | null | undefined) => (iso && Math.abs(Date.now() - new Date(iso).getTime()) < 60_000 ? t('layout.pipeline.justNow') : fmtRelative(iso))
  const next = nextAt(kev?.checked_at, kev?.interval_hours)
  // a pull due within the minute, or overdue (the box runs it on its next tick): "any minute"
  const soon = (iso: string | null) => (iso && new Date(iso).getTime() - Date.now() < 60_000 ? t('layout.pipeline.soon') : fmtRelative(iso))
  const checked = kev?.checked_at ?? newest
  const feedLine = state === 'off' ? t('layout.pipeline.feedOff')
    : state === 'failed' ? t('layout.pipeline.feedFailed', { ago: ago(checked), next: soon(next) })
      : state === 'never' ? t('layout.pipeline.feedNever', { next: soon(next) })
        : next ? t('layout.pipeline.feedLine', { ago: ago(checked), next: soon(next) }) : t('layout.pipeline.feedChecked', { ago: ago(checked) })
  const feedTone: Tone = state === 'ok' ? 'ok' : state === 'off' ? 'off' : 'warn'
  const pass = status.data?.match?.last_at
  const matchLine = pass ? t('layout.pipeline.matchLast', { ago: ago(pass) }) : t('layout.pipeline.matchEvery')
  const alertLine = !findingsOn || overview.isError ? null : alerts === null ? t('layout.pipeline.alertsOff')
    : alerts ? `${t('layout.pipeline.alertsSent', { count: alerts.sent, days: alerts.days })}${failed ? `, ${t('layout.pipeline.alertsFailed', { count: failed })}` : ''}${seen ? `, ${t('layout.pipeline.alertsSeen', { count: seen })}` : ''}` : null

  return (
    <Popover.Root open={open} onOpenChange={setOpen}>
      <Popover.Trigger title={newest ? t('layout.fresh.title', { time: fmtDateTime(newest) }) : undefined}
        className="inline-flex h-7 items-center gap-2 rounded-md px-2 text-meta whitespace-nowrap text-muted ring-1 ring-transparent ring-inset transition-colors hover:bg-sunken hover:text-ink data-[state=open]:bg-sunken data-[state=open]:text-ink data-[state=open]:ring-rule-strong">
        <Dot tone={chipTone} />
        {/* the words on a phone too, for a screen reader: the dot alone says nothing */}
        <span className="sr-only sm:not-sr-only">{chip}</span>
        <ChevronDown aria-hidden className={cn('hidden size-3.5 text-faint transition-transform duration-(--motion-base) sm:block', open && 'rotate-180')} />
      </Popover.Trigger>
      <Popover.Portal>
        <Popover.Content aria-label={t('layout.pipeline.label')} align="end" sideOffset={8} collisionPadding={12}
          className="z-[60] w-[min(22rem,calc(100vw-24px))] rounded-lg bg-surface p-1.5 shadow-md animate-pop data-[state=closed]:animate-pop-out">
          <ol className="grid">
            <Step tone={feedTone} name={t('layout.pipeline.feed')} to="/settings/feeds" onGo={() => setOpen(false)}>{feedLine}</Step>
            {findingsOn ? <Step tone={pass ? 'ok' : 'off'} name={t('layout.pipeline.match')}>{matchLine}</Step> : null}
            {alertLine ? <Step tone={alerts === null ? 'off' : failed ? 'warn' : 'ok'} name={t('layout.pipeline.alerts')} to="/settings/channels/history" onGo={() => setOpen(false)}
              action={failed && canMark && alerts?.last_failed_at ? <Button size="sm" className="-my-1 shrink-0" busy={mark.isPending} busyLabel={t('busy.saving')} title={t('notify:history.seen.hint')} onClick={() => run({ until: alerts.last_failed_at! })}><Check aria-hidden />{t('notify:history.seen.mark')}</Button> : null}>{alertLine}</Step> : null}
          </ol>
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  )
}

function Dot({ tone }: { tone: Tone }) {
  return <i aria-hidden className={cn('size-1.75 shrink-0 rounded-full', tone === 'ok' ? 'bg-ok-vivid ring-3 ring-ok-soft' : tone === 'warn' ? 'bg-warn-vivid ring-3 ring-warn-soft' : 'bg-control ring-3 ring-off-soft')} />
}

/** One step: its state dot, its name (a link to where it is set up) with its action at the right, and one line of what it last did and does next. */
function Step({ tone, name, to, onGo, action, children }: { tone: Tone; name: string; to?: string; onGo?: () => void; action?: ReactNode; children: ReactNode }) {
  const title = <span className="text-sm font-medium text-ink">{name}</span>
  return (
    <li className="grid grid-cols-[16px_minmax(0,1fr)] items-baseline gap-x-2 rounded-md px-2.5 py-2">
      <span className="grid h-5 place-items-center self-start"><Dot tone={tone} /></span>
      <span className="grid gap-0.5">
        <span className="flex items-center justify-between gap-2">
          {to ? <Link to={to} onClick={onGo} className="w-fit no-underline underline-offset-3 hover:underline">{title}</Link> : title}
          {action}
        </span>
        <span className="text-meta text-muted">{children}</span>
      </span>
    </li>
  )
}
