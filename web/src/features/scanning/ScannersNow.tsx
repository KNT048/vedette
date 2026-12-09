import { useTranslation } from 'react-i18next'
import type { TFunction } from 'i18next'
import { Card } from '@/components/common/Card'
import { Section } from '@/components/common/PageHeader'
import { QueryState } from '@/components/common/States'
import { TextLink } from '@/components/common/TextLink'
import { fmtDateTime, fmtNumber } from '@/lib/format'
import { useNow } from '@/lib/useNow'
import { useRunEngines } from './api'
import { runHref } from './places'
import { RunBar } from './RunParts'
import type { EnginePlace, RunEngine } from './types'

// "Scanners now": what every scan engine is doing, from GET /runs/engines. Every figure and sentence is the box's: an end time only
// where the box has one (eta_at), why the next run waits in the box's own words. Nothing is estimated here.

const busy = (e: RunEngine) => e.places.some((p) => p.run) || e.waiting.people + e.waiting.scheduled + e.waiting.background > 0 || !!e.waiting.next

/** "12 min", "1 h", "1 h 5 min". */
export function span(t: TFunction<'scanning'>, min: number): string {
  if (min < 60) return t('overview.board.minutes', { m: min })
  const h = Math.floor(min / 60)
  return min % 60 ? t('overview.board.hourMin', { h, m: min % 60 }) : t('overview.board.hours', { h })
}

/** "about 4 min left" from the box's end time (the full time is the hover text). Nothing when the box cannot tell. */
export function Left({ eta }: { eta: string | null }) {
  const { t } = useTranslation('scanning')
  const now = useNow()
  if (!eta) return null
  const ms = new Date(eta).getTime() - now
  return <span title={fmtDateTime(eta)}>{ms < 60_000 ? t('overview.board.almostDone') : t('overview.board.timeLeft', { d: span(t, Math.ceil(ms / 60_000)) })}</span>
}

function Place({ p, shared }: { p: EnginePlace; shared: boolean }) {
  const { t } = useTranslation('scanning')
  const r = p.run
  const label = p.kept_for === 'people' ? t('overview.board.keptForPeople') : shared ? t('overview.board.shared') : null
  const tag = label ? <span className="text-caption font-medium uppercase tracking-wide text-faint">{label}</span> : null
  if (!r) {
    return (
      <li className="flex flex-wrap items-baseline gap-x-2 text-meta text-muted">
        {tag}
        <span>{t('overview.board.free')}</span>
      </li>
    )
  }
  const by = r.requested_by ?? (r.priority === 'scheduled' ? t('overview.board.scheduled') : t('runs.byBox'))
  return (
    <li className="grid gap-1">
      <div className="flex flex-wrap items-baseline gap-x-2">
        {tag}
        <TextLink to={runHref(r.id, 'scans')} className="text-sm font-medium [overflow-wrap:anywhere]">{r.title}</TextLink>
      </div>
      <p className="flex flex-wrap items-baseline gap-x-3 text-meta text-muted">
        <span className="[overflow-wrap:anywhere]">{by}</span>
        {r.progress ? <span className="tabular-nums">{t('runs.count', { done: fmtNumber(r.progress.done), total: fmtNumber(r.progress.total) })}</span> : null}
        <Left eta={r.eta_at} />
      </p>
      {r.progress ? <div className="max-w-sm"><RunBar done={r.progress.done} total={r.progress.total} label={t('runs.progressOf', { title: r.title })} /></div> : null}
    </li>
  )
}

function BackgroundDone({ at }: { at: string }) {
  const { t } = useTranslation('scanning')
  const now = useNow()
  const ms = new Date(at).getTime() - now
  if (ms <= 0) return null
  return <p title={fmtDateTime(at)}>{t('overview.board.backgroundDone', { d: span(t, Math.max(1, Math.ceil(ms / 60_000))) })}</p>
}

function Waiting({ e }: { e: RunEngine }) {
  const { t } = useTranslation('scanning')
  const w = e.waiting
  const counts = [
    w.people ? t('overview.board.waitingPeople', { count: w.people }) : null,
    w.scheduled ? t('overview.board.waitingScheduled', { count: w.scheduled }) : null,
    w.background ? t('overview.board.waitingBackground', { count: w.background }) : null,
  ].filter(Boolean)
  if (!counts.length && !w.next && !e.background_eta_at) return null
  return (
    <div className="grid gap-1 border-t border-rule pt-2 text-meta text-muted">
      {counts.length ? <p><span className="font-medium text-ink">{t('overview.board.waiting')}</span> {counts.join(' · ')}</p> : null}
      {w.next ? (
        <p>
          <span className="font-medium text-ink">{t('overview.board.next')}</span>{' '}
          <TextLink to={runHref(w.next.id, 'scans')} className="[overflow-wrap:anywhere]">{w.next.title}</TextLink>
          <span className="block">{w.next.why}</span>
        </p>
      ) : null}
      {e.background_eta_at ? <BackgroundDone at={e.background_eta_at} /> : null}
    </div>
  )
}

function EngineCard({ e, name }: { e: RunEngine; name: string }) {
  return (
    <Card className="grid gap-3">
      <h3 className="text-sm font-semibold">{name}</h3>
      <ul className="grid gap-3">
        {e.places.map((p, i) => <Place key={i} p={p} shared={e.places.length > 1} />)}
      </ul>
      <Waiting e={e} />
    </Card>
  )
}

/** The Scans overview's "Scanners now": a card for each busy engine (its places, what waits and why, when the background work ends),
 *  one quiet line for the idle ones, and a single line when every scanner is free. */
export function ScannersNow() {
  const { t } = useTranslation('scanning')
  const q = useRunEngines()
  // a lane shared by several engines (nmap: discovery and device checks) has its own name; one engine's lane takes the engine's
  const name = (id: string) => t(`overview.board.lane.${id}`, { defaultValue: t(`engines.${id}.name`, { defaultValue: id }) })
  return (
    <Section id="running" title={t('overview.runningTitle')}>
      <QueryState query={q}>
        {({ items }) => {
          const on = items.filter(busy)
          const idle = items.filter((e) => !busy(e))
          if (!on.length) return <p className="text-meta text-muted">{t('overview.board.allFree')}</p>
          return (
            <div className="grid gap-3">
              <div className="grid gap-3 lg:grid-cols-2">{on.map((e) => <EngineCard key={e.id} e={e} name={name(e.id)} />)}</div>
              {idle.length ? <p className="flex flex-wrap gap-x-4 gap-y-1 text-meta text-muted">{idle.map((e) => <span key={e.id}>{t('overview.board.freeEngine', { name: name(e.id) })}</span>)}</p> : null}
            </div>
          )
        }}
      </QueryState>
    </Section>
  )
}
