import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, ApiError } from '@/lib/api'
import type { DeviceCheckNow, EngineId, ForecastAction, HistoryRun, RunForecast, RunEngine, Run, RunDetail, RunList, RunStatus, RunningJob, Safety, SafetyInput, SafetySaved, Scanning, ScopeCost, ScopeCostInput } from './types'
import type { z } from 'zod'
import type { RangeAdd } from './contract'
import { useCan } from '@/lib/session'
import { follow, type WithOutcome } from '@/lib/outcomeFollow'
import type { Outcome } from '@/lib/outcome'
import type { SourcesState } from '@/features/inventory/types'

/** GET /scanning: the page, the engines, the shared safety block and the runs going on (served by core, so it answers while every
 *  engine's module is off). Read every 5 s while a run goes on (its progress), every 30 s otherwise so the top-bar indicator sees a
 *  run another page or a schedule started; never in a hidden tab (TanStack's default). Tests shorten it. */
export const scanningPoll = { runningMs: 5000, idleMs: 30_000 }
export const useScanning = (enabled = true) => useQuery({
  queryKey: ['scanning'], queryFn: () => api.get<Scanning>('/scanning'), enabled,
  refetchInterval: (q) => (q.state.data?.running.length ? scanningPoll.runningMs : scanningPoll.idleMs),
})

/** GET /runs/engines: what each scan engine is doing now (its places, what waits and why), read again every 10 s while the page is
 *  visible (TanStack's default stops a hidden tab). Tests shorten it. */
export const enginesPoll = { ms: 10_000 }
export const useRunEngines = () => useQuery({
  queryKey: ['scanning', 'engines'], queryFn: () => api.get<{ items: RunEngine[] }>('/runs/engines'), refetchInterval: () => enginesPoll.ms,
})

/** GET /runs/forecast: what pressing a "… now" button would do now (start at once, queue behind a run, or be refused), asked of the box
 *  and read again every 15 s while the page is visible (TanStack stops a hidden tab); tests shorten it. The box answers 403 to a person
 *  who may not press the action, so nothing is asked for one (the same role the button needs); a failed read shows no forecast: the press
 *  still answers for itself. `subjectId` is the device or public target; none for a LAN sweep. */
export const forecastPoll = { ms: 15_000 }
const FORECAST_ROLE = { lan_sweep: 'admin', device_check: 'admin', snmp_read: 'admin', external_scan: 'operator', vuln_check: 'operator' } as const
export function useForecast(action: ForecastAction, subjectId: string | null | undefined, enabled = true) {
  const may = useCan(FORECAST_ROLE[action])
  const subject = subjectId ?? ''
  return useQuery({
    queryKey: ['scanning', 'forecast', action, subject],
    queryFn: () => api.get<RunForecast>(`/runs/forecast?action=${action}${subject ? `&subject_id=${encodeURIComponent(subject)}` : ''}`),
    enabled: enabled && may && (action === 'lan_sweep' || subject !== ''),
    refetchInterval: () => forecastPoll.ms, retry: false,
  })
}

/** The answer of GET /scanning/history; with an asset it also carries that device's check state and the box's next checks of it
 *  (its own estimates, null when it cannot tell). */
export type HistoryAnswer = { items: HistoryRun[]; now?: DeviceCheckNow | null; next_check_at?: string | null; next_full_ports_at?: string | null }

/** GET /scanning/history: the LAN runs and public scans with their outcome; every 30 s while the tab is open. With an
 *  asset, only the runs that reached that device: its checks and the SNMP reads that asked it. */
export const useScanningHistory = (asset?: string | null) => useQuery({
  queryKey: asset ? ['scanning', 'history', asset] : ['scanning', 'history'],
  queryFn: () => api.get<HistoryAnswer>(asset ? `/scanning/history?asset=${encodeURIComponent(asset)}` : '/scanning/history'),
  // a device whose check is running or waiting is read again about every 15 s, so its time left and place in the line stay true
  refetchInterval: (q) => (q.state.data?.now ? 15_000 : 30_000),
})

function useRefresh() {
  const qc = useQueryClient()
  return () => {
    // the switches and the block move other modules' state: their pages read them again
    for (const k of ['modules', 'scan', 'inventory', 'exposure', 'honeypot']) void qc.invalidateQueries({ queryKey: [k] })
  }
}

/** PATCH /scanning/engines/{id}: the answer is the whole page (one switch can move several engines). */
export function useSetEngine() {
  const qc = useQueryClient()
  const refresh = useRefresh()
  return useMutation({
    mutationFn: (v: { id: EngineId; enabled: boolean; withDependencies?: boolean }) =>
      api.patch<Scanning>(`/scanning/engines/${encodeURIComponent(v.id)}`, { enabled: v.enabled, ...(v.withDependencies ? { with_dependencies: true } : {}) }),
    onSuccess: (page) => { qc.setQueryData(['scanning'], page); refresh() },
  })
}

/** PUT /scanning/safety: the one writer of the shared block (inventory stores it). */
export function useSaveSafety() {
  const qc = useQueryClient()
  const refresh = useRefresh()
  return useMutation({
    // b.version is the block the form was built on (#860): another one stored is 409 safety_changed, nothing stored; the page reads again
    mutationFn: (b: SafetyInput) => api.put<SafetySaved>('/scanning/safety', b),
    onSuccess: () => { void qc.invalidateQueries({ queryKey: ['scanning'] }); refresh() },
    onError: (e) => { if (e instanceof ApiError && e.code === 'safety_changed') void qc.invalidateQueries({ queryKey: ['scanning'] }) },
  })
}

/** POST /scanning/safety/estimate: what one pass over the scope as typed would cost, before it is saved (the box's numbers; keyed by
 *  the values, so the card follows the form; the last answer stays while the next is read). */
export const useScopeCost = (b: ScopeCostInput, enabled = true) => useQuery({
  queryKey: ['scanning', 'estimate', b], queryFn: () => api.post<ScopeCost>('/scanning/safety/estimate', b), enabled, placeholderData: keepPreviousData, staleTime: 60_000,
})

/** POST /scanning/safety/ranges (#860): one range added, or the shown ranges confirmed, in one transaction on the server, never a
 *  read-modify-write of the block. The tick confirms exactly what the dialog showed (shown_ranges, shown_confirmed_at): another
 *  admin's change since is 409 scope_changed and nothing is stored; the page reads the block again. */
export function useAddRange() {
  const qc = useQueryClient()
  const refresh = useRefresh()
  return useMutation({
    mutationFn: (b: z.infer<typeof RangeAdd>) => api.post<SafetySaved>('/scanning/safety/ranges', b),
    onSuccess: () => { void qc.invalidateQueries({ queryKey: ['scanning'] }); refresh() },
    onError: (e) => { if (e instanceof ApiError && e.code === 'scope_changed') void qc.invalidateQueries({ queryKey: ['scanning'] }) },
  })
}

/** POST /scanning/safety/exclusions: one exclusion added in one transaction on the server, never a read-modify-write of the block;
 *  the answer is the whole block with its new version (an entry that is already covered leaves it unchanged). */
export function useAddExclusion() {
  const qc = useQueryClient()
  const refresh = useRefresh()
  return useMutation({
    mutationFn: (entry: string) => api.post<Safety>('/scanning/safety/exclusions', { entry }),
    onSuccess: () => { void qc.invalidateQueries({ queryKey: ['scanning'] }); refresh() },
  })
}

/** POST /scanning/engines/nmap-discovery/run: "Scan the LAN now" (no targets) or check these devices now; `override` names the
 *  devices the person consented to check although the automatic scope leaves them out (the consent dialog). */
export type DiscoveryRun = { targets?: string[]; override?: string[] }
export function useRunDiscovery() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (v?: DiscoveryRun) => api.post<RunningJob>('/scanning/engines/nmap-discovery/run', v?.targets?.length ? { targets: v.targets, ...(v.override?.length ? { override: v.override } : {}) } : {}),
    // the 202 run goes into the page at once, so the button shows it (and never "finished") before the next read
    onSuccess: (j) => {
      qc.setQueryData<Scanning>(['scanning'], (d) => (d && !d.running.some((r) => r.id === j.id) ? { ...d, running: [...d.running, j] } : d))
      return qc.invalidateQueries({ queryKey: ['scanning'] })
    },
  })
}

/** The tick of Scans › Policy given where a scan needs it (the consent dialog, the scope dialog): with networks, through POST
 *  /scanning/safety/ranges confirming exactly the networks shown (409 scope_changed when another admin changed them); with none, the
 *  block as read saved with the tick (PUT /scanning/safety, 409 safety_changed when it moved since). */
export function useConfirmScope() {
  const qc = useQueryClient()
  const refresh = useRefresh()
  return useMutation({
    mutationFn: (s: Safety) => (s.scope.lan_ranges.length
      ? api.post<SafetySaved>('/scanning/safety/ranges', { range: s.scope.lan_ranges[0]!, confirm: true, shown_ranges: s.scope.lan_ranges, shown_confirmed_at: s.scope.confirmed_at } satisfies z.infer<typeof RangeAdd>)
      : api.put<SafetySaved>('/scanning/safety', {
        scope: { lan_ranges: [], confirmed: true }, window: { days: s.window.days, from: s.window.from, to: s.window.to }, speed: s.speed,
        exclusions: s.exclusions, fragile: { kinds: s.fragile.kinds, regular_scan_kinds: s.fragile.regular_scan_kinds }, version: s.version,
      } satisfies SafetyInput)),
    onSuccess: () => { void qc.invalidateQueries({ queryKey: ['scanning'] }); refresh() },
    onError: () => { void qc.invalidateQueries({ queryKey: ['scanning'] }) },
  })
}

/** PUT /inventory/devices/{id}/sources for several devices: their network scan turned on (included in the automatic scans) or off.
 *  One call per device, in order; the first refusal stops the rest and is the error. Every device read follows. */
export function useSetDeviceScan() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: async (v: { ids: string[]; scan: 'on' | 'off' | 'default' }) => {
      let outcome: Outcome | undefined
      for (const id of v.ids) outcome = (await api.put<WithOutcome<SourcesState>>(`/inventory/devices/${encodeURIComponent(id)}/sources`, { scan: v.scan }).then(follow)).outcome ?? outcome
      // what came of it: the last device's answer (a network scan switch changes no finding by itself)
      return { count: v.ids.length, outcome }
    },
    onSettled: () => { void qc.invalidateQueries({ queryKey: ['inventory'] }); void qc.invalidateQueries({ queryKey: ['scan'] }) },
  })
}

/** A run that holds its lane now (its progress moves) and one that waits for it (queued, or waiting for a window or another run). */
export const runMoves = (s: RunStatus) => s === 'running' || s === 'stopping'
export const runWaits = (s: RunStatus) => s === 'queued' || s === 'waiting'

/** How often a list or a run is read again: every 5 s while one moves, every 30 s while one waits, otherwise not. Tests shorten it. */
export const runsPoll = { movingMs: 5000, waitingMs: 30_000 }
const pollFor = (statuses: RunStatus[]): number | false =>
  statuses.some(runMoves) ? runsPoll.movingMs : statuses.some(runWaits) ? runsPoll.waitingMs : false

/** The filters of the Runs list (the query of GET /runs); empty strings ask for every value. */
export type RunQuery = { q: string; kind: string; status: string; device: string; offset: number; limit: number }

export function runsUrl(p: RunQuery): string {
  const qs = new URLSearchParams()
  if (p.q) qs.set('q', p.q)
  if (p.kind) qs.set('kind', p.kind)
  if (p.status) qs.set('status', p.status)
  if (p.device) { qs.set('subject_kind', 'device'); qs.set('subject_id', p.device) }
  if (p.offset) qs.set('offset', String(p.offset))
  qs.set('limit', String(p.limit))
  return `/runs?${qs}`
}

/** GET /runs: one page of every run of every engine, newest first. The page stays while the next one loads (lists keep their page),
 *  and it is read again every 30 s (every 5 s while a run on it moves). */
export const useRunList = (p: RunQuery, enabled = true) => useQuery({
  queryKey: ['scanning', 'runs', p], queryFn: () => api.get<RunList>(runsUrl(p)), placeholderData: keepPreviousData, enabled,
  refetchInterval: (q) => (q.state.data?.items.some((r) => runMoves(r.status)) ? runsPoll.movingMs : runsPoll.waitingMs),
})

/** GET /runs/{id}: one run with its steps, devices, log tail and the runs under it; read again while it moves or waits. */
export const useRun = (id: string, enabled = true) => useQuery({
  queryKey: ['scanning', 'run', id], queryFn: () => api.get<RunDetail>(`/runs/${encodeURIComponent(id)}`), retry: false, enabled: enabled && id !== '',
  refetchInterval: (q) => (q.state.data ? pollFor([q.state.data.status, ...q.state.data.children.map((c) => c.status)]) : false),
})

/** POST /runs/{id}/stop or /resume: the answer is the run as it is now; every run read (the list, the page, GET /scanning) reads again. */
export function useRunAction() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (v: { id: string; action: 'stop' | 'resume' }) => api.post<Run>(`/runs/${encodeURIComponent(v.id)}/${v.action}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['scanning'] }),
  })
}
