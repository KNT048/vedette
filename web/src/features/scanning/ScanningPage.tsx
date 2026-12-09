import { useEffect, useRef } from 'react'
import { Navigate, useLocation, useSearchParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { DependencyLink } from '@/components/common/DependencyLink'
import { PageHeader } from '@/components/common/PageHeader'
import { PageTabs } from '@/components/common/PageFrame'
import { QueryState } from '@/components/common/States'
import { CredentialedTab } from '@/features/scan/CredentialedTab'
import { RescanLog } from '@/features/scan/RescanLog'
import { ProbesTab } from '@/features/scan/ProbesTab'
import { useRuns } from '@/features/scan/api'
import { CREDENTIALED_IN_UI } from '@/lib/credentialed'
import { fmtWhen } from '@/lib/format'
import { useModuleEnabled } from '@/lib/modules'
import { useCan } from '@/lib/session'
import { Overview } from './Overview'
import { ScanNowButton } from './ScanNow'
import { useScanning } from './api'
import { EnginesTab } from './EnginesTab'
import { runHref, SCANS } from './places'
import { runningLabel } from './runningLabel'
import { RunsTab } from './RunsTab'
import { SafetyTab } from './SafetyTab'
import type { Scanning } from './types'

/** Says once when a LAN vulnerability check ends (done, stopped, auto-stopped), so a stop is always seen (S-SCAN-4). */
function useRunEndToast(on: boolean) {
  const { t } = useTranslation('scan')
  const runs = useRuns(on)
  const list = runs.data?.items
  const live = list?.find((r) => r.status === 'running' || r.status === 'stopping')
  const liveId = useRef<string | null>(null)
  useEffect(() => {
    if (live) { liveId.current = live.id; return }
    const prev = liveId.current
    if (!prev) return
    liveId.current = null
    const r = list?.find((x) => x.id === prev)
    if (!r) return
    const reason = (r.stop_reason ?? '').replace(/\.$/, '')
    if (r.status === 'stopped' || r.status === 'auto_stopped') {
      const text = t(reason ? 'toast.endedEarly' : 'toast.endedEarlyNoReason', { done: r.done, total: r.total, reason })
      if (r.stop_reason?.startsWith('You pressed Stop')) toast.success(text)
      else toast.warning(text)
    }
    else toast.success(t('toast.done', { count: r.matched }))
  }, [live, list, t])
}

/** The rescan log and the request log belong to the vulnerability checks (scan module, Preview): while it is off they say so, with its switch. */
function NucleiOnly({ children }: { children: React.ReactNode }) {
  const { t } = useTranslation('scanning')
  const on = useModuleEnabled('scan')
  if (on === undefined) return null
  if (!on) return <DependencyLink reason={t('nucleiOff')} to="/scans?tab=engines#engine-nuclei-switch" label={t('nucleiOffLink')} />
  return <>{children}</>
}

/** Advanced: every engine with its switch and own settings, then the logs of the vulnerability checks (automatic rescans, probes). */
function Advanced({ d }: { d: Scanning }) {
  const { t } = useTranslation('scanning')
  const { hash } = useLocation()
  // the old Request log tab and a link to the rescan log land on their part of this tab
  useEffect(() => { if (hash === '#probes' || hash === '#auto') document.getElementById(hash.slice(1))?.scrollIntoView({ block: 'start' }) }, [hash])
  return (
    <div className="grid gap-10">
      <div>
        <p className="mb-5 max-w-3xl text-meta text-muted">{t('page.enginesDescription')}</p>
        <EnginesTab d={d} />
      </div>
      <NucleiOnly><div className="grid gap-10"><RescanLog /><ProbesTab /></div></NucleiOnly>
    </div>
  )
}

function Page({ d }: { d: Scanning }) {
  const { t } = useTranslation('scanning')
  const admin = useCan('admin')
  const scanOn = useModuleEnabled('scan') === true
  useRunEndToast(scanOn)
  const disc = d.engines.find((e) => e.id === 'nmap-discovery')
  const next = disc?.enabled ? disc.next_run_at : null
  const summary = d.running.length ? t('page.metaRunning', { what: runningLabel(t, d.running) })
    : next ? t('page.metaNext', { when: fmtWhen(next) }) : disc && !disc.enabled ? t('page.metaOff') : t('page.metaIdle')
  // the page's one action; while the scope or discovery is missing, "Needs you" holds the fix instead of a refused button
  const canSweep = admin && !!disc?.enabled && !!d.safety.scope.confirmed_at && d.safety.scope.lan_ranges.length > 0
  return (
    <>
      <PageHeader title={t('common:shell.scans')} summary={summary} info={<><p>{t('page.info')}</p><p>{t('page.infoContext')}</p></>}
        actions={canSweep ? <ScanNowButton targets="lan" size="sm" showProgress={false} forecast /> : null}
        stories={['S-SCAN-1', 'S-SCAN-2', 'S-SCAN-3', 'S-SCAN-4', 'S-INV-1']} />
      <PageTabs label={t('page.tabs')} tabs={[
        { id: 'overview', label: t('page.tab.overview'), panel: <Overview d={d} /> },
        { id: 'policy', label: t('page.tab.policy'), panel: <SafetyTab s={d.safety} /> },
        // Every run of every engine, vulnerability checks included (core lists them whatever module is on)
        { id: 'runs', label: t('page.tab.runs'), panel: <RunsTab /> },
        // The engines, the rescan log and the request log: what a person rarely needs (the id keeps the old ?tab=engines links)
        { id: 'engines', label: t('page.tab.advanced'), panel: <Advanced d={d} /> },
        // Not offered in v1 (no backend); kept for after v1
        ...(CREDENTIALED_IN_UI ? [{ id: 'credentialed', label: t('page.tab.credentialed'), panel: <CredentialedTab /> }] : []),
      ]} />
    </>
  )
}

/** The tab names of older links: Safety became Scan policy, the old Vulnerability scans page's Automatic rescans tab is Runs, the
 *  Credentialed tab is Advanced while this release does not offer it. */
const OLD_TAB: Record<string, string> = { safety: 'policy', auto: 'runs', ...(CREDENTIALED_IN_UI ? {} : { credentialed: 'engines' }) }

/**
 * Older links, forwarded to where their part is now:
 * - the old Vulnerability scans page (`/scans?run=`, `?target=`): the run's page, the device's page, the public target's page;
 * - the History tab became Runs: `job=`/`run=` opens its run, `asset=` the runs of its device;
 * - the Request log tab is a part of Advanced (`#probes`);
 * - a renamed tab (OLD_TAB);
 * - a link to an engine's card with no tab (`#snmp`, `#engine-nuclei-switch`, from before Overview was the first tab) opens Advanced.
 */
const ENGINE_IDS = ['passive', 'nmap-discovery', 'nmap-versions', 'snmp', 'osquery', 'wazuh', 'nuclei', 'zap', 'openvas', 'honeypot']
function moved(params: URLSearchParams, hash: string): string | null {
  const tab = params.get('tab')
  const run = params.get('run')
  const target = params.get('target')
  if (tab === 'history' || run) {
    const job = params.get('job') ?? run
    if (job) return runHref(job, 'scans')
  }
  if (target?.startsWith('ext:')) return `/exposure/${encodeURIComponent(target.slice(4))}`
  if (target) return `/devices/${encodeURIComponent(target)}?tab=checks` // the device's check buttons
  const p = new URLSearchParams(params)
  if (tab === 'probes') { p.set('tab', 'engines'); return `${SCANS}?${p}#probes` }
  if (tab === 'history') {
    p.set('tab', 'runs')
    const asset = p.get('asset')
    if (asset) p.set('runs.device', asset)
    p.delete('asset')
    return `${SCANS}?${p}`
  }
  if (tab && OLD_TAB[tab]) { p.set('tab', OLD_TAB[tab]); return `${SCANS}?${p}${hash}` }
  if (!tab && hash) {
    const id = hash.startsWith('#engine-') ? hash.slice('#engine-'.length).replace(/-switch$/, '') : hash.slice(1)
    if (ENGINE_IDS.includes(id)) { p.set('tab', 'engines'); return `${SCANS}?${p}${hash}` }
  }
  return null
}

/**
 * Scans (S-SCAN-4, #850): every engine of the box on one page, grouped by what it does, with the one scan policy, the runs and the
 * vulnerability checks' logs. GET /scanning is served by core, so the page answers whatever engine module is off; each engine's own
 * switch turns its module on.
 */
export default function ScanningPage() {
  const q = useScanning()
  const [params] = useSearchParams()
  const { hash } = useLocation()
  const to = moved(params, hash)
  if (to) return <Navigate to={to} replace />
  return <QueryState query={q}>{(d) => <Page d={d} />}</QueryState>
}
