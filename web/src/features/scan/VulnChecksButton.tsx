import { useEffect, useId, useRef, useState } from 'react'
import { Link, useNavigate } from 'react-router'
import { useTranslation } from 'react-i18next'
import { useOutcomeWords } from '@/components/common/ActionResult'
import { toast } from 'sonner'
import { ShieldCheck } from 'lucide-react'
import { Card } from '@/components/common/Card'
import { InactiveButton, RunningButton } from '@/components/common/ActionPopover'
import { JobProgress } from '@/components/progress/JobProgress'
import { Button } from '@/components/ui/button'
import { useModuleEnabled } from '@/lib/modules'
import { useCan, useMe } from '@/lib/session'
import { isLive, useRuns, useScanConfig, useStartRun, useTargets } from './api'
import { vulnCount, vulnLabel, vulnNothing } from './vulnCount'
import { runHref } from '@/features/scanning/places'
import { useForecast, useSetDeviceScan } from '@/features/scanning/api'
import { CONSENT_REASONS, staysGentle, type ScanFacts } from '@/features/scanning/canScan'
import { ScanPickDialog, type PickChoice } from '@/features/scanning/ScanPickDialog'
import type { ScanTarget } from './types'
import { ForecastLine, isRefused, useRefusalText } from '@/features/scanning/ForecastLine'
import { errorText } from '@/lib/errorText'

/** The most devices of one run (contract.ts POST /scans/runs, scan errTooMany). */
const MAX = 200

/**
 * #850 review r2 N4 (director's decision): the button that starts vulnerability checks (operator, POST /scans/runs), only while the
 * vulnerability checks (scan module, Preview) are on. `targets` = these devices (a device page, a selection: a person's own pick) or
 * 'lan' = every device the box may check without a person's own pick (never the box, never a fragile, unclassified or hand-added one).
 * Every such button follows the box's one rule (vulnCount): it says what the run will check ("Check 5 suspected findings on 3 devices"),
 * sends only the devices that have something to check, and with nothing to check says so and offers no run. A device outside the
 * automatic scans (needs_consent), one that cannot be checked, and in a selection one checked only on a person's own pick (fragile,
 * not classified, the box) are named in the consent dialog (ScanPickDialog) the press opens; the box stays a person's own pick here.
 * More than 200 is said, never cut. Its progress shows under the button and the run opens in Scans › History.
 */
export function VulnChecksButton({ targets, devices, selection = false, size = 'sm', here = false, showProgress = true, describedBy, compact = false }: { targets: string[] | 'lan'; /** What the page knows of the devices (their scan_scope), for the reason a device needs consent. */ devices?: ScanFacts[]; /** A selection of the Devices list (Select all may have ticked it): a device checked only on a person's own pick is ticked by name in the dialog. */ selection?: boolean; size?: 'sm' | 'md'; /** One device's own page: the words leave out "on 1 device". */ here?: boolean; /** Show the progress card under the button (default true); off where the page already shows the run (#877 r1 L12). */ showProgress?: boolean; /** The id of a line that says what the button does. */ describedBy?: string; /** A toolbar (the Devices list's selection): "Run safe checks (N)" alone, at one width; what the run checks is its description,
   *  why it cannot run opens from it (InactiveButton), its run shows in it and its progress opens from it (RunningButton). */ compact?: boolean }) {
  const { t } = useTranslation(['scan', 'scanning'])
  const on = useModuleEnabled('scan') === true
  const can = useCan('operator')
  const admin = useCan('admin') // a consent for devices outside the automatic scope is an administrator's (POST /scans/runs override)
  const runs = useRuns(on)
  const cfg = useScanConfig(on)
  const all = useTargets(on)
  const start = useStartRun()
  const include = useSetDeviceScan()
  const say = useOutcomeWords()
  const [mine, setMine] = useState<string | null>(null)
  const [asking, setAsking] = useState(false)
  // the device page's own button: what the box says a press would do now (GET /runs/forecast)
  const forecastId = useId()
  const one = here && targets !== 'lan' && targets.length === 1 ? targets[0]! : null
  const forecast = useForecast('vuln_check', one, on && !!one && !start.isPending && !mine).data
  const navigate = useNavigate()
  const refusal = useRefusalText()
  const me = useMe()
  // compact: the end of the person's own run is a toast with its link (the button has no line under it to say it)
  const ended = compact && !!mine && !!runs.data && runs.data.items.find(isLive) === undefined
  const told = useRef<string | null>(null)
  useEffect(() => {
    if (!ended || !mine || told.current === mine) return
    const id = mine
    told.current = id
    toast.success(t('checks.finished'), { action: { label: t('checks.openRun'), onClick: () => void navigate(runHref(id)) } })
  }, [ended]) // eslint-disable-line react-hooks/exhaustive-deps -- once, when the run ends
  if (!on) return null
  const live = runs.data?.items.find(isLive)
  const ours = live && live.id === mine ? live : null
  const of = targets === 'lan' ? (all.data?.items ?? []).filter((x) => x.kind === 'internal' && x.selectable && !x.pick_only && !x.box).map((x) => x.id) : targets
  // the box's rule: only the devices with something to check are sent (a failed read sends the pick; the box leaves them out itself)
  const c = vulnCount(all.data?.items, of)
  const sorted = sortPick(all.data?.items, c.ids, selection)
  const reading = !all.data && !all.isError
  const nothing = c.counted && of.length > 0 && c.none ? vulnNothing(t, c) : null
  const dialog = sorted.consent.length > 0 || sorted.pick.length > 0 || (selection && sorted.blocked.length > 0)
  const blocked = !can ? t('common:needRole', { role: t('common:role.operator') })
    : cfg.data && !cfg.data.can_scan ? cfg.data.block_reason
    : live && !ours ? t('checks.otherRunning')
    : runs.data?.engine_busy ? t('start.engineBusy')
    : targets === 'lan' && all.data && of.length === 0 ? t('checks.none')
    : targets !== 'lan' && of.length === 0 ? t('start.none')
    : !dialog && c.ids.length > MAX ? t('start.tooMany', { max: MAX, count: c.ids.length }) : null
  const refused = !blocked && isRefused(forecast)
  // with nothing to check there is no button: only why (a toolbar keeps its button, and says why from it)
  if (nothing && !ours && !compact) return <p role="status" className="text-meta text-muted">{nothing}</p>
  const leftOut = c.counted && !c.none && c.ids.length < of.length ? t('checks.leftOut', { count: of.length - c.ids.length }) : null
  const facts = new Map((devices ?? []).map((d) => [d.id, d]))
  const label = (id: string) => facts.get(id)?.label ?? all.data?.items.find((x) => x.id === id)?.label ?? id
  const ipOf = (id: string) => all.data?.items.find((x) => x.id === id)?.ip
  const begun = (r: { id: string }) => { setMine(r.id); toast.success(t('start.started')) }
  const press = () => {
    if (dialog) { setAsking(true); return }
    start.mutate({ targets: sorted.go }, { onSuccess: begun, onError: (e) => toast.error(errorText(e)) })
  }
  /** The dialog's choice: the run first (with the consent for this run), then, when asked, the devices included in the automatic scans. */
  const chosen = async (ch: PickChoice) => {
    const consent = sorted.consent
    const r = await start.mutateAsync({ targets: [...sorted.go, ...ch.picked, ...(ch.consent ? consent : [])], override: ch.consent ? consent : undefined })
    setAsking(false)
    begun(r)
    if (ch.include) includeAfter(consent.filter((id) => !isPaused(facts.get(id))))
  }
  const includeAfter = (list: string[]) => {
    if (!list.length) return
    include.mutate({ ids: list, scan: 'on' }, { onSuccess: (r) => say.toast(r.outcome, { said: t('scanning:pick.included', { count: r.count }) }), onError: (e) => toast.error(errorText(e)) })
  }
  const consentWhy = (id: string) => {
    const r = facts.get(id)?.scan_scope?.reason
    return (CONSENT_REASONS as readonly string[]).includes(r ?? '') ? t(`scanning:pick.consent.${r}`) : t('scanning:pick.consent.unknown')
  }
  const pickDialog = asking ? (
    <ScanPickDialog open onOpenChange={setAsking} mode="vuln" count={of.length} go={sorted.go} max={MAX}
      consent={sorted.consent.map((id) => ({ id, label: label(id), ip: ipOf(id), why: consentWhy(id) }))}
      blocked={sorted.blocked.map((x) => ({ id: x.id, label: label(x.id), ip: ipOf(x.id), why: blockedWhy(t, x.reason), link: x.reason === 'regular_scan_never' ? `/devices/${encodeURIComponent(x.id)}?tab=overview#scan-settings` : undefined }))}
      pick={sorted.pick.map((id) => ({ id, label: label(id), ip: ipOf(id) }))}
      gentle={sorted.consent.some((id) => staysGentle(facts.get(id)))} canConsent={admin} failures={[start]} onRun={chosen} />
  ) : null
  if (compact) {
    const count = targets === 'lan' ? of.length : targets.length
    // one device's own page keeps the words of what it checks; a selection says how many are ticked, at one width
    const text = here ? vulnLabel(t, c, true) : t('checks.selected', { count })
    const content = <><ShieldCheck />{text}</>
    if (ours) {
      return (
        <RunningButton size={size} name={text} busyLabel={t('checks.running')} idle={content}>
          <ChecksPanel run={ours} />
        </RunningButton>
      )
    }
    const why = blocked ?? nothing ?? (refused && forecast ? refusal(forecast) : null)
    // the reason is said once the person's role and the devices are read (never an inactive button that turns active a moment later)
    const settled = me.data !== undefined && !reading
    if (why && settled) return <InactiveButton size={size} name={text} reason={why} fix={live && !ours ? <Link to={runHref(live.id)}>{t('checks.openRun')}</Link> : null}>{content}</InactiveButton>
    // what the run checks ("Check 2 unconfirmed findings on 1 device", and who is left out) is the button's description
    const queued = forecast && forecast.starts !== 'now' && forecast.starts !== 'refused' ? forecast.message : null
    const what = here ? queued ?? '' : [c.counted ? vulnLabel(t, c, false) : null, leftOut].filter(Boolean).join('. ')
    return (
      <>
        <Button size={size} disabled={!settled || !!why} busy={start.isPending} busyLabel={t('checks.running')} title={what || undefined}
          aria-describedby={[describedBy, what ? forecastId : null].filter(Boolean).join(' ') || undefined} onClick={press}>
          {content}
        </Button>
        {what ? <span id={forecastId} hidden>{what}</span> : null}
        {pickDialog}
      </>
    )
  }
  return (
    <div className="grid min-w-0 gap-2">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <Button size={size} disabled={!!blocked || reading || refused} busy={start.isPending || !!ours} busyLabel={t('checks.running')} aria-describedby={[describedBy, refused ? forecastId : null].filter(Boolean).join(' ') || undefined}
          onClick={press}>
          <ShieldCheck />{vulnLabel(t, c, here)}
        </Button>
        {blocked && !ours ? <span className="text-meta text-muted">{blocked}{live && !ours ? <> <Link to={runHref(live.id)} className="link">{t('checks.openRun')}</Link></> : null}</span>
          : leftOut && !ours ? <span className="text-meta text-muted">{leftOut}</span> : null}
      </div>
      {!blocked && !ours ? <ForecastLine forecast={forecast} id={forecastId} /> : null}
      {ours && showProgress ? (
        <Card><ChecksPanel run={ours} /></Card>
      ) : ours ? null : mine && live === undefined && runs.data ? <p role="status" className="text-meta text-muted">{t('checks.finished')} <Link to={runHref(mine)} className="link">{t('checks.openRun')}</Link></p> : null}
      {pickDialog}
    </div>
  )
}

/** The progress of a run of safe checks where it was started: which device of how many, Open the run, then JobProgress. In a card under
 *  the button, or in the popover of a compact one. */
function ChecksPanel({ run }: { run: { id: string; done: number; total: number; status: string; progress: Parameters<typeof JobProgress>[0]['progress'] } }) {
  const { t } = useTranslation(['scan', 'scanning'])
  return (
    <div className="grid min-w-0 gap-2">
      <div className="flex flex-wrap items-center justify-between gap-2 text-sm">
        <span className="font-medium text-ink">{t('progress.device', { n: Math.min(run.done + 1, run.total), total: run.total })}</span>
        <Link to={runHref(run.id)} className="text-meta link">{t('checks.openRun')}</Link>
      </div>
      {run.status === 'stopping' ? null : <JobProgress progress={run.progress} />}
    </div>
  )
}

type T = (k: string, o?: Record<string, unknown>) => string
const SHORT = new Set(['excluded', 'no_ip', 'ignored', 'not_local'])
/** A target the checks cannot reach, in the dialog's short words. */
function blockedWhy(t: T, r: string) {
  if (r === 'regular_scan_never') return t('scanning:pick.blocked.never')
  return SHORT.has(r) ? t(`scanning:pick.blocked.${r}`) : t(`scan:reason.${r}`)
}

/** A device already included and only paused needs no switch to be included. */
const isPaused = (d?: ScanFacts) => d?.scan_scope?.reason === 'agent_address' || d?.scan_scope?.reason === 'address_doubt'

/** The devices of a pick that have something to check, sorted for the dialog: checked as they are, outside the automatic scans
 *  (needs_consent), never (the reason), and in a selection the ones a person ticks by name. A device the list does not hold goes:
 *  the box decides. */
export function sortPick(items: ScanTarget[] | undefined, ids: string[], selection: boolean) {
  const byId = new Map((items ?? []).map((x) => [x.id, x]))
  const out = { go: [] as string[], consent: [] as string[], blocked: [] as { id: string; reason: string }[], pick: [] as string[] }
  for (const id of ids) {
    const x = byId.get(id)
    if (!x) out.go.push(id)
    else if (x.reason === 'needs_consent') out.consent.push(id)
    else if (!x.selectable) out.blocked.push({ id, reason: x.reason ?? 'out_of_scope' })
    else if (selection && (x.pick_only || x.box)) out.pick.push(id)
    else out.go.push(id)
  }
  return out
}
