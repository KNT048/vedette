import { useEffect, useId, useRef, useState } from 'react'
import { Link, useLocation, useNavigate } from 'react-router'
import { useTranslation } from 'react-i18next'
import { useOutcomeWords } from '@/components/common/ActionResult'
import { toast } from 'sonner'
import { Play, ScanSearch } from 'lucide-react'
import { InactiveButton, RunningButton } from '@/components/common/ActionPopover'
import { JobProgress } from '@/components/progress/JobProgress'
import { Button } from '@/components/ui/button'
import { Tooltip } from '@/components/ui/tooltip'
import type { JobProgress as Progress } from '@/lib/progress'
import { useCan, useMe } from '@/lib/session'
import { cn } from '@/lib/utils'
import { useForecast, useRunDiscovery, useScanning, useSetDeviceScan } from './api'
import { boxLevel, CONSENT_REASONS, planPick, staysGentle, type ConsentReason, type ScanFacts } from './canScan'
import { ScanPickDialog, type PickChoice, type PickEntry } from './ScanPickDialog'
import type { RunningJob } from './types'
import { ApiError } from '@/lib/api'
import { isRefused, useRefusalText } from './ForecastLine'
import { ScopeDialog } from './Fixes'
import { isHere, runHref, runsHref } from './places'
import { runningLabel } from './runningLabel'
import { errorText } from '@/lib/errorText'

/** The most devices one run takes (contract.ts DiscoveryRunInput.targets max). */
const MAX_RUN_TARGETS = 64

type Look = { label?: string; variant?: 'primary' | 'secondary' | 'ghost'; size?: 'sm' | 'md'; className?: string; /** The id of a line that says what the button does. */ describedBy?: string }

/** Any other job (the exposure deep scan): the caller starts it and owns its state; this gives it the same button and progress. */
export type ScanNowJob = Look & {
  onStart: () => void
  running: boolean
  /** The button's words while it runs (default "Scanning…"). */
  runningLabel?: string
  pending?: boolean
  /** Why it cannot start now, shown under the button (and as its title); null when it can. */
  blocked?: string | null
  /** The running job's progress; `undefined` shows none here (the page shows it elsewhere, e.g. its own progress row). */
  progress?: Progress | null
  describedBy?: string
}
/** A LAN check with nmap (POST /scanning/engines/nmap-discovery/run): device ids or IPs (a device page, the Devices list
 *  selection) or the whole LAN scope, which the server resolves (never the box, never outside the scope or the exclusions). */
export type ScanNowLan = Look & { targets: string[] | 'lan'; /** In a page header: on a phone the icon only (named by aria-label), as the header's other buttons. */ iconOnPhone?: boolean; /** What the page knows of the target devices (their scan_scope): who needs consent and who cannot be scanned, before the press. A device left out goes, and the server asks. */ devices?: ScanFacts[]; /** The page's main button: ask the box what the press would do (a LAN sweep, or one device): a press that would queue says so as the button's description, one it would refuse makes the button inactive with the box's reason. Off on selections. */ forecast?: boolean }

/**
 * #850: Scan now where the person is (S-INV-1, S-SCAN-1): "Check this device now" (one device), "Scan selected (N)", "Scan network
 * now", and "Deep scan now" on a public target (job mode). The scan buttons sit in toolbars and headers, so they are the button alone,
 * never a line under or beside it, and the row around them never grows or moves: a run of it (or the sweep in its way) shows in the
 * button and its progress (JobProgress, #834; the queue line; Open the run) opens from it (RunningButton), never a modal; why it cannot
 * start opens from it with the way to fix it there (InactiveButton, docs/UI.md §0): the scope commitment opens its dialog, a network is
 * added in Scan policy, network discovery is turned on; the end of the run is a toast.
 */
export function ScanNowButton(props: ScanNowLan | ScanNowJob) {
  return 'onStart' in props ? <JobButton {...props} /> : <LanButton {...props} />
}

function JobButton({ label, runningLabel, variant = 'primary', size, className, onStart, running, pending, blocked, progress, describedBy }: ScanNowJob) {
  const { t } = useTranslation('scanning')
  return (
    <div className={cn('grid min-w-0 gap-2', className)}>
      <Button variant={variant} size={size} className="w-fit" onClick={onStart} disabled={!!blocked || running} busy={!!pending} busyLabel={runningLabel ?? t('scanNow.running')} title={blocked ?? undefined} aria-describedby={describedBy}>
        <Play />{label ?? t('scanNow.deep')}
      </Button>
      {blocked && !describedBy ? <span className="text-meta text-muted">{blocked}</span> : null}
      {running && progress !== undefined ? <JobProgress progress={progress} /> : null}
    </div>
  )
}

function LanButton({ targets, devices, label, variant = 'primary', size, className, describedBy, forecast = false, iconOnPhone = false }: ScanNowLan) {
  const { t } = useTranslation('scanning')
  const admin = useCan('admin')
  const me = useMe()
  const q = useScanning()
  const run = useRunDiscovery()
  const include = useSetDeviceScan()
  const say = useOutcomeWords()
  const [mine, setMine] = useState<string | null>(null)
  const [asking, setAsking] = useState(false)
  const [scoping, setScoping] = useState(false)
  // a device the server asked consent for although the page did not know it needed it (a read without scan_scope, or one that moved)
  const [asked, setAsked] = useState<{ id: string; reason: ConsentReason }[]>([])
  const disc = q.data?.engines.find((e) => e.id === 'nmap-discovery')
  const running = q.data?.running ?? []
  // review r1 of #944: one check per device at a time: a run of this one device started anywhere (another row, the device page) is
  // ours too, so every button for that device shows it running
  const ours = running.find((j) => j.id === mine) ?? (targets !== 'lan' && targets.length === 1 ? running.find((j) => j.engine === 'nmap-discovery' && j.target_id === targets[0]) ?? null : null)
  // A busy scanner never blocks a person's ask: the box queues it behind the run in its way and says so (its progress line). The one
  // refusal left is a second LAN sweep while one goes on: that sweep is the answer, so the button points at it instead.
  const sweeping = targets === 'lan' && !ours ? running.find((j) => j.engine === 'nmap-discovery' && j.target_id === null && j.label.startsWith('LAN sweep') && j.id !== mine) ?? null : null
  const finished = !!mine && !ours && !!q.data && !run.isPending
  const ids = targets === 'lan' ? [] : targets
  // every ticked device counts: the dialog says what happens to each
  const text = label ?? (targets === 'lan' ? t('scanNow.lan') : ids.length === 1 ? t('scanNow.device') : t('scanNow.selected', { count: ids.length }))
  const facts = new Map((devices ?? []).map((d) => [d.id, d]))
  const sorted = planPick(ids, facts)
  for (const a of asked) {
    if (!sorted.go.includes(a.id)) continue
    sorted.go = sorted.go.filter((x) => x !== a.id)
    sorted.consent.push(a)
  }
  const box = boxLevel(q.data)
  const needsScope = box === 'scope'
  // a device pick asks first when a device needs consent, cannot be scanned, or the commitment is not given (its tick is in the dialog)
  const dialog = targets !== 'lan' && ids.length > 0 && (sorted.consent.length > 0 || sorted.blocked.length > 0 || needsScope)
  const noRanges = targets === 'lan' && !!q.data && q.data.safety.scope.lan_ranges.length === 0
  // the reason it cannot start, and the fix where it is (docs/UI.md §0)
  // an empty device pick is refused before anything else: the API reads an empty target list as a sweep of every network
  const blocked = !admin ? t('common:needRole', { role: t('common:role.admin') })
    : targets !== 'lan' && ids.length === 0 ? t('scanNow.none')
    : !disc ? null
    : targets === 'lan' && noRanges ? t('scanNow.noRanges')
    : targets === 'lan' && needsScope ? t('scanNow.needsScope')
    : !disc.enabled ? t('scanNow.discoveryOff')
    : disc.state === 'unavailable' || disc.state === 'error' ? disc.reason
    : !dialog && ids.length > MAX_RUN_TARGETS ? t('scanNow.tooMany', { max: MAX_RUN_TARGETS, count: ids.length }) : null
  // what the box says a press would do now: asked only for the one thing this button does, when nothing local already says no and no run of ours goes on
  const f = useForecast(targets === 'lan' ? 'lan_sweep' : 'device_check', targets === 'lan' ? null : ids[0], forecast && !!disc && !blocked && !ours && !sweeping && (targets === 'lan' || ids.length === 1))
  const said = forecast && !blocked && !ours && !sweeping && !run.isPending ? f.data : undefined
  // the commitment a device pick asks for in the dialog is no refusal of the button
  const refused = isRefused(said) && !(dialog && said?.reason === 'scope_not_confirmed')
  const forecastId = useId()
  const refusal = useRefusalText()
  // what a press would do when it would not simply start (it asks for consent first, it queues behind a run) is the button's
  // description (hover, screen readers), not a line beside it
  const queuedLine = !said ? null : said.starts === 'refused' && said.reason === 'needs_consent' ? t('forecast.askConsent')
    : !refused && said.starts !== 'now' ? said.message || null : null
  const navigate = useNavigate()
  const { pathname } = useLocation()
  // the end of the person's own run is a toast (the button has no line under it to say it)
  const told = useRef<string | null>(null)
  useEffect(() => {
    if (!finished || told.current === mine) return
    told.current = mine
    const one = targets !== 'lan' && ids.length === 1
    const to = one ? `/devices/${encodeURIComponent(ids[0]!)}` : '/devices'
    // on the page it would open, the page itself shows what the scan found: no link to it
    toast.success(t('scanNow.finished'), pathname === to ? undefined : { action: { label: t(one ? 'scanNow.seeDevice' : 'scanNow.seeDevices'), onClick: () => void navigate(to) } })
  }, [finished]) // eslint-disable-line react-hooks/exhaustive-deps -- once, when the run ends
  const started = (j: RunningJob) => {
    setMine(j.id)
    if (j.queued) toast.success(t('scanNow.queuedToast'), { description: j.progress?.message ?? undefined })
    else toast.success(t('scanNow.started'))
  }
  /** The server asked consent for a device the page let go: it joins the dialog's consent group. */
  const consentAsked = (e: unknown) => {
    if (!(e instanceof ApiError) || e.code !== 'needs_consent') return false
    const target = String(e.details.target ?? '')
    const id = ids.includes(target) ? target : ids.find((x) => facts.get(x)?.ip === target) ?? (ids.length === 1 ? ids[0]! : '')
    if (!id) return false
    const r = String(e.details.reason ?? '')
    setAsked((l) => [...l.filter((x) => x.id !== id), { id, reason: (CONSENT_REASONS as readonly string[]).includes(r) ? (r as ConsentReason) : 'outside_networks' }])
    return true
  }
  const press = () => {
    if (dialog) { setAsking(true); return }
    run.mutate(targets === 'lan' ? undefined : { targets: ids }, {
      onSuccess: started,
      onError: (e) => {
        if (consentAsked(e)) { setAsking(true); return }
        toast.error(errorText(e))
        // the scope changed since the page read it (no network left, the commitment withdrawn): read it again, so the button says why
        if (e instanceof ApiError && (e.code === 'no_ranges' || e.code === 'scope_not_confirmed')) void q.refetch()
      },
    })
  }
  /** The dialog's choice: the run first (with the consent for this run), then, when asked, the devices included in the automatic scans. */
  const chosen = async (c: PickChoice) => {
    const consent = sorted.consent.map((x) => x.id)
    try {
      const j = await run.mutateAsync({ targets: [...sorted.go, ...(c.consent ? consent : [])], override: c.consent ? consent : undefined })
      setAsking(false)
      started(j)
    } catch (e) {
      consentAsked(e)
      throw e
    }
    // a device already included and only paused needs no switch
    if (c.include) includeAfter(sorted.consent.filter((x) => x.reason !== 'agent_address' && x.reason !== 'address_doubt').map((x) => x.id))
  }
  const includeAfter = (list: string[]) => {
    if (!list.length) return
    include.mutate({ ids: list, scan: 'on' }, { onSuccess: (r) => say.toast(r.outcome, { said: t('pick.included', { count: r.count }) }), onError: (e) => toast.error(errorText(e)) })
  }
  const entry = (id: string, why?: string, link?: string): PickEntry => ({ id, label: facts.get(id)?.label ?? id, ip: facts.get(id)?.ip, why, link })
  const pickDialog = asking ? (
    <ScanPickDialog open onOpenChange={setAsking} mode="nmap" count={ids.length} go={sorted.go} max={MAX_RUN_TARGETS}
      consent={sorted.consent.map((x) => entry(x.id, t(`pick.consent.${x.reason}`)))}
      blocked={sorted.blocked.map((x) => entry(x.id, t(`pick.blocked.${x.reason}`), x.reason === 'never' ? `/devices/${encodeURIComponent(x.id)}?tab=overview#scan-settings` : undefined))}
      gentle={sorted.consent.some((x) => staysGentle(facts.get(x.id)))}
      safety={needsScope ? q.data?.safety : null} failures={[run]} onRun={chosen} />
  ) : null
  const content = <><Play />{iconOnPhone ? <span className="max-sm:hidden">{text}</span> : text}</>
  // icon only on a phone: no room kept for the busy words there either (the Button keeps the width of its busy label)
  const look = { variant, size, className: cn(iconOnPhone && 'max-sm:[&>span]:after:content-none', className), 'aria-label': iconOnPhone ? text : undefined }
  // the run of this button, or the sweep in its way: the button says it, and its progress opens from it
  const shown = ours ?? sweeping
  if (shown) {
    return (
      <RunningButton {...look} name={shown.label} busyLabel={t(shown.queued ? 'scanNow.queued' : 'scanNow.running')} idle={content}>
        <RunPanel job={shown} />
      </RunningButton>
    )
  }
  // opened from the popover of the inactive button; it stays open when the saved commitment makes the button active again
  const scopeDialog = scoping ? <ScopeDialog open onOpenChange={setScoping} /> : null
  // why it cannot start, with the fix where there is one: from the button, never under it
  const why = blocked ?? (refused && said ? refusal(said) : null)
  // the reason is said once the box and the person's role are read (never an inactive button that turns active a moment later)
  const settled = !!q.data && me.data !== undefined
  if (why && settled) {
    const fix = !admin ? null
      : targets === 'lan' && noRanges ? <Link to="/scans?tab=policy#scope">{t('scanNow.addNetwork')}</Link>
      // the scope dialog belongs to the button, not to the popover (that closes as the dialog takes the focus)
      : targets === 'lan' && needsScope ? <Button size="sm" onClick={() => setScoping(true)}>{t('scope.open')}</Button>
      : disc && !disc.enabled ? <Link to="/scans?tab=engines#engine-nmap-discovery-switch">{t('scanNow.turnOnDiscovery')}</Link> : null
    return (
      <>
        <InactiveButton {...look} name={text} reason={why} fix={fix}>{content}</InactiveButton>
        {scopeDialog}
      </>
    )
  }
  return (
    <>
      <Button {...look} disabled={!settled || !!why} busy={run.isPending} busyLabel={t('scanNow.running')} title={queuedLine ?? undefined}
        aria-describedby={[describedBy, queuedLine ? forecastId : null].filter(Boolean).join(' ') || undefined} onClick={press}>
        {content}
      </Button>
      {queuedLine ? <span id={forecastId} hidden>{queuedLine}</span> : null}
      {pickDialog}
      {scopeDialog}
    </>
  )
}

/** A run's progress where it was started: its title and Open the run, then the step, bar and clock (JobProgress), or while it waits
 *  the box's line of what it waits for and when it starts (no step, bar or clock yet), in the popover of the run's button. */
function RunPanel({ job }: { job: RunningJob }) {
  const { t } = useTranslation('scanning')
  return (
    <div className="grid min-w-0 gap-2">
      <div className="flex flex-wrap items-center justify-between gap-2 text-sm">
        <span className="min-w-0 font-medium text-ink [overflow-wrap:anywhere]">{job.label}</span>
        <Link to={runHref(job.id)} className="text-meta link">{t('scanNow.openRun')}</Link>
      </div>
      {job.queued ? <p className="text-meta text-muted">{job.progress?.message ?? t('scanNow.queued')}</p> : <JobProgress progress={job.progress} />}
    </div>
  )
}

/**
 * #850: "1 scan running" in the shell (phone top bar, sidebar foot, `shell.status` slot): one run opens its run page, several open the
 * Runs tab with the runs going on (all runs when some wait). Every engine's runs, the public scans included, from the one read of GET
 * /scanning; the runs that wait for the scanner are counted apart ("1 scan running, 2 queued"). On the page it would open it is a
 * status, not a link to the page you are on.
 */
export function ScansRunningIndicator({ className, compact = false }: { className?: string; compact?: boolean }) {
  const { t } = useTranslation('scanning')
  const here = useLocation()
  const q = useScanning()
  const running = q.data?.running ?? []
  if (running.length === 0) return null
  const label = runningLabel(t, running)
  const to = running.length === 1 ? runHref(running[0]!.id) : runsHref(running.some((j) => j.queued) ? {} : { status: 'running' })
  const look = cn('inline-flex h-8 items-center gap-2 rounded-md border border-rule bg-accent-soft text-meta font-medium text-ink', compact ? 'px-2' : 'px-3', className)
  const body = (
    <>
      <ScanSearch className="size-4 text-accent" aria-hidden />
      <span aria-hidden className={compact ? 'tabular-nums' : undefined}>{compact ? running.length : label}</span>
    </>
  )
  const item = isHere(to, here)
    ? <span role="status" aria-label={label} className={look}>{body}</span>
    : <Link to={to} aria-label={label} className={cn(look, 'hover:bg-sunken')}>{body}</Link>
  // compact (the phone top bar, the rail): the number only, its name in the shared Tooltip (the link's own label already says it)
  return compact ? <Tooltip content={label} describe={false}>{item}</Tooltip> : item
}
