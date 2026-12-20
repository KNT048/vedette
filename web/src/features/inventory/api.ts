import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import i18n from 'i18next'
import { loadNamespaces } from '@/lib/i18n'
import { toast } from 'sonner'
import { api, ApiError } from '@/lib/api'
import { follow, type WithOutcome } from '@/lib/outcomeFollow'
import { useModuleEnabled } from '@/lib/modules'
import type { AssetKind } from '@/lib/types'
import type {
  AddDeviceInput, AddDeviceResult, AgentKind, AgentReport, AgentsResponse, CatalogResponse, CreateTokenResult, DeviceDetail, DevicesResponse, DeviceSourcesView,
  ImportResult, InventorySettings, KeepSeparateInput, MergeChoice, MergeInput, MergePreview, RegularScan, SamePairs, SampleResult, Sensor, SensorPatch, SensorsResponse, SettingsInput, SettingsSaved, SourcesInput, SourcesState, SnmpResponse, SplitInput,
  DeviceSnmp, DeviceSnmpInput, DetectedField, SnmpCheckResult,
  WazuhConnection, WazuhInput, WazuhTestResult, AppliedValue, IdentityGate,
} from './types'

/** A field of the identity an applying source can show (INV-67). */
export type AppliedField = 'vendor' | 'model' | 'os' | 'kind'

/** The device page reads its device again every minute while it is open, so "last seen", a new agent report and its software show
 *  without a reload (the lists keep their page: their page lives in the URL). */
export const devicePoll = { ms: 60_000 } // a test shortens it
/** How often a device whose check runs is read again: its page, and the list while one of its rows is checking. */
export const checkPoll = { page: 3_000, list: 10_000 }
/** A check that is expected to end soon: checking and not late (waiting for the first data load can take many minutes). */
export const checkRunning = (c: DeviceDetail['check'] | undefined) => c?.state === 'checking' && !c.late
/** Every device, both lists (Devices and To review) from one read, read again every minute while open: a quiet device that earns a
 *  look moves to To review on the screen too, so the two tabs never say opposite things about one device for long. */
export const useDevices = () => useQuery({ queryKey: ['inventory', 'devices'], queryFn: () => api.get<DevicesResponse>('/inventory/devices'),
  // while a device's check runs (not one that is late: that one can take long) the list is read every 10 s, so Checking turns into its result
  refetchInterval: (q) => (q.state.status === 'error' ? false : q.state.data?.items.some((d) => checkRunning(d.check)) ? Math.min(devicePoll.ms, checkPoll.list) : devicePoll.ms) })
/** The software lines of each device that the Devices search's `software:` words hold (GET /inventory/devices?software=): the
 *  list itself carries no lines, so the server matches them. Read only while the search has such words; the last answer stays while the
 *  next is read, so typing does not empty the list. */
export const useSoftwareMatches = (words: string[]) => useQuery({
  queryKey: ['inventory', 'devices', 'software', words], enabled: words.length > 0, placeholderData: (prev) => prev,
  queryFn: () => api.get<DevicesResponse>(`/inventory/devices?software=${encodeURIComponent(words.join(','))}`),
})
/** The devices GET /inventory/devices keeps for one search (`q=`, `type=`): the server matches, so a page that searches never loads
 *  the whole list to filter it in the browser. Read only while `query` (a URL query string) is set. */
export const useDevicesWhere = (query: string) => useQuery({
  queryKey: ['inventory', 'devices', 'where', query], enabled: query !== '',
  queryFn: () => api.get<DevicesResponse>(`/inventory/devices?${query}`),
})
/** The devices a person ignored (the Ignored tab), read only while that tab is open. */
export const useIgnoredDevices = (enabled = true) => useQuery({ queryKey: ['inventory', 'devices', 'ignored'], queryFn: () => api.get<DevicesResponse>('/inventory/devices?ignored=true'), enabled })
export const useDevice = (id: string, enabled = true) => useQuery({ queryKey: ['inventory', 'device', id], queryFn: () => api.get<DeviceDetail>(`/inventory/devices/${encodeURIComponent(id)}`), retry: false, enabled: enabled && id !== '',
  // while its check runs the page reads the device every 3 s: a typed version shows Checking, then Checked just now, with no reload
  refetchInterval: (q) => (q.state.status === 'error' ? false : checkRunning(q.state.data?.check) ? Math.min(devicePoll.ms, checkPoll.page) : devicePoll.ms) })
/** The device's three source rows (network scan, SNMP, agent), each decided on the server. `modules` names the state of the modules
 *  behind them, so turning one on or off (from a row or from Settings) reads the rows again. */
/** The box's own agent reads its packages and ports now: its source rows come back read, and the device page reads the box again. */
export function useBoxCheck(id: string) {
  const qc = useQueryClient()
  return useMutation({ mutationFn: () => api.post<WithOutcome<DeviceSourcesView>>('/inventory/box/check').then(follow), onSuccess: () => {
    void qc.invalidateQueries({ queryKey: ['inventory', 'device', id] })
  } })
}
/** How long the source rows are read again while SNMP waits for its first read: the read after a save is immediate, so a row still
 *  waiting after this is not going to change by itself (SNMP blocked: a lost secret, an address the scan policy refuses; or the next
 *  scan window), and the page stops asking. Saving or checking SNMP again starts it over (useDeviceSnmpActions). */
export const snmpWaitPoll = { ms: 120_000, since: new Map<string, number>() }
const snmpWaitSince = snmpWaitPoll.since
const snmpWaiting = (v: DeviceSourcesView | undefined) => !!v?.rows.some((r) => r.source === 'snmp' && r.state === 'waiting')
export const useDeviceSourceRows = (id: string, modules: string, enabled = true) =>
  useQuery({ queryKey: ['inventory', 'device', id, 'sources', modules], queryFn: () => api.get<DeviceSourcesView>(`/inventory/devices/${encodeURIComponent(id)}/sources`), retry: false, enabled: enabled && id !== '',
    // SNMP set up and not read yet: its first read (or its failure) shows within seconds, on the Sources card and the check card alike,
    // for a bounded time (snmpWaitPoll)
    refetchInterval: (q) => {
      if (q.state.status === 'error' || !snmpWaiting(q.state.data)) { snmpWaitSince.delete(id); return false }
      const since = snmpWaitSince.get(id) ?? Date.now()
      snmpWaitSince.set(id, since)
      return Date.now() - since < snmpWaitPoll.ms ? checkPoll.page : false
    } })
/** The device's source rows (scan, SNMP, agent) and the modules behind them: the one reading of where each source stands, for the
 *  Sources card and the check card (its SNMP line), so the two never disagree. */
export function useSourceRows(id: string, enabled = true) {
  const snmpOn = useModuleEnabled('sensor-active') === true
  const agentsOn = useModuleEnabled('agent-intake') === true
  return { q: useDeviceSourceRows(id, `${snmpOn}|${agentsOn}`, enabled), snmpOn, agentsOn }
}
/** The contract allows at most 80 characters in `q` (the backend answers 400 above that; the mock clips). A pasted long text is clipped here so suggestions keep working. */
export const CATALOG_Q_MAX = 80
export const catalogPath = (q: string) => `/inventory/catalog?q=${encodeURIComponent(q.trim().slice(0, CATALOG_Q_MAX).trim())}`
export const useCatalog = (q: string) =>
  useQuery({ queryKey: ['inventory', 'catalog', q.trim().slice(0, CATALOG_Q_MAX)], queryFn: () => api.get<CatalogResponse>(catalogPath(q)), placeholderData: (prev) => prev, enabled: q.trim() !== '' })
export const useSettings = (enabled = true) => useQuery({ queryKey: ['inventory', 'settings'], queryFn: () => api.get<InventorySettings>('/inventory/settings'), retry: false, enabled })
// While the box is starting the sensor the row is read again every 10 s, so "Starting…" turns into "Reporting" by itself.
export const useSensors = () => useQuery({ queryKey: ['inventory', 'sensors'], queryFn: () => api.get<SensorsResponse>('/inventory/sensors'), retry: false,
  refetchInterval: (q) => (q.state.status !== 'error' && q.state.data?.sensors.some((s) => s.status === 'starting') ? 10_000 : false) })
/** Container-only install: choose the SPAN card among the cards the sensor reported; the row follows the answer. */
export function useSensorCard(id: string) {
  const qc = useQueryClient()
  return useMutation({ mutationFn: (b: SensorPatch) => api.patch<Sensor>(`/inventory/sensors/${encodeURIComponent(id)}`, b), onSuccess: () => qc.invalidateQueries({ queryKey: ['inventory', 'sensors'] }) })
}
/** `enabled` false while the agent-intake module is off: a module that is off answers 404, so the GUI does not ask. */
export const useAgents = (enabled = true) => useQuery({ queryKey: ['inventory', 'agents'], queryFn: () => api.get<AgentsResponse>('/inventory/agents'), retry: false, enabled })

/** "I updated it" for agent-read software (S-MIT-1, agent-intake INV-23): which agent of this box reads the device and the open ask.
 *  `enabled` false while agent-intake is off (its routes answer 404). */
const reportPath = (id: string) => `/inventory/agents/devices/${encodeURIComponent(id)}/report`
export const useAgentReport = (id: string, enabled = true) =>
  useQuery({ queryKey: ['inventory', 'agent-report', id], queryFn: () => api.get<AgentReport>(reportPath(id)), retry: false, enabled, staleTime: 30_000 })
/** Ask the device's osquery agent to send its software now; the answer is the device's new state (every row of it shows the open ask). */
export function useAskReport(id: string) {
  const qc = useQueryClient()
  return useMutation({ mutationFn: () => api.post<AgentReport>(reportPath(id)), onSuccess: (r) => qc.setQueryData(['inventory', 'agent-report', id], r) })
}

/** `enabled` false while sensor-active is off (its SNMP routes answer 404 then), so the GUI does not ask. */
export const useSnmp = (enabled = true) => useQuery({ queryKey: ['inventory', 'snmp'], queryFn: () => api.get<SnmpResponse>('/inventory/snmp'), retry: false, enabled })
/** Dismiss every SNMP notice (what the box changed by itself); the list is read again. */
export function useDismissSnmpNotices() {
  const qc = useQueryClient()
  return useMutation({ mutationFn: () => api.post('/inventory/snmp/notices/dismiss'), onSuccess: () => qc.invalidateQueries({ queryKey: ['inventory', 'snmp'] }) })
}

/** After every device change: refresh the list, the detail and the other module pages that read assets (feeds, findings). The
 *  caller's own callback (its toast, closing its dialog) waits only for the device the change was made on (`id`), read again so its
 *  row shows the new value as the toast appears; the lists and the other modules' pages are read again in the background and never
 *  hold the answer back (the box's page with hundreds of lines and the findings pages take seconds to read). */
function useInvalidate(id?: string) {
  const qc = useQueryClient()
  return () => {
    const own = (q: { queryKey: readonly unknown[] }) => !!id && q.queryKey.length === 3 && q.queryKey[1] === 'device' && q.queryKey[2] === id
    void qc.invalidateQueries({ queryKey: ['inventory'], predicate: (q) => !own(q) })
    void qc.invalidateQueries({ queryKey: ['feeds'] })
    void qc.invalidateQueries({ queryKey: ['findings'] })
    return id ? qc.invalidateQueries({ queryKey: ['inventory', 'device', id], exact: true }) : Promise.resolve()
  }
}

export function useAddDevice() {
  const inv = useInvalidate()
  return useMutation({ mutationFn: (b: AddDeviceInput) => api.post<WithOutcome<AddDeviceResult>>('/inventory/devices', b).then(follow), onSuccess: inv })
}
export function useImportDevices() {
  const inv = useInvalidate()
  return useMutation({ mutationFn: (b: { filename: string; size: number; sha256: string; text: string }) => api.post<ImportResult>('/inventory/import', b), onSuccess: inv })
}
/** Approve every given device, one after the other (one POST each); it stops at the first failure and says how many it did. */
export function useApproveAll() {
  const inv = useInvalidate()
  return useMutation({
    mutationFn: async (ids: string[]) => {
      let done = 0
      try {
        for (const id of ids) {
          await api.post(`/inventory/devices/${encodeURIComponent(id)}/approve`)
          done++
        }
      } catch (e) {
        throw Object.assign(e instanceof Error ? e : new Error(String(e)), { done })
      }
      return done
    },
    onSettled: inv,
  })
}
export function useDeviceAction(id: string) {
  const inv = useInvalidate(id)
  const base = `/inventory/devices/${encodeURIComponent(id)}`
  return {
    approve: useMutation({ mutationFn: () => api.post(`${base}/approve`), onSuccess: inv }),
    suspicious: useMutation({ mutationFn: (suspicious: boolean) => api.post(`${base}/suspicious`, { suspicious }), onSuccess: inv }),
    /** Ignore (known, not watched) or stop ignoring (back to To review). */
    ignore: useMutation({ mutationFn: (ignored: boolean) => api.post<WithOutcome>(`${base}/ignore`, { ignored }).then(follow), onSuccess: inv }),
    /** Remove from the list; `agent` stop also stops its osquery agent (admin), keep leaves it running (it adds the device back). */
    remove: useMutation({ mutationFn: (agent?: 'keep' | 'stop') => api.del(agent ? `${base}?agent=${agent}` : base), onSuccess: inv }),
    /** A trusted source reads another value than the one a person entered (INV-47): use the detected one, or keep the entered one. */
    useDetected: useMutation({ mutationFn: (b: { field: DetectedField; detected: string }) => api.post<WithOutcome>(`${base}/differs/${b.field}/use`, { detected: b.detected }).then(follow), onSuccess: inv }),
    /** INV-65: Not this, for the suggestion read from one kind of text (a different value later is a new suggestion). */
    dismissSuggestion: useMutation({ mutationFn: (kind: string) => api.post<WithOutcome>(`${base}/suggestions/${kind}/dismiss`).then(follow), onSuccess: inv }),
    /** INV-67: Not this of a value an applying source shows (its value_key), and its Undo. */
    notThis: useMutation({ mutationFn: (b: { field: AppliedField; source: AppliedValue['source']; value_key: string }) => api.post<WithOutcome>(`${base}/identity/${b.field}/not-this`, { source: b.source, value_key: b.value_key }).then(follow), onSuccess: inv }),
    undoNotThis: useMutation({ mutationFn: (b: { field: AppliedField; source: AppliedValue['source']; value_key: string }) => api.post<WithOutcome>(`${base}/identity/${b.field}/not-this/undo`, { source: b.source, value_key: b.value_key }).then(follow), onSuccess: inv }),
    keepEntered: useMutation({ mutationFn: (b: { field: DetectedField; detected: string }) => api.post(`${base}/differs/${b.field}/keep`, { detected: b.detected }), onSuccess: inv }),
    patch: useMutation({ mutationFn: (b: { name?: string; kind?: AssetKind; fragile?: boolean; regular_scan?: RegularScan; notes?: string; os?: string }) => api.patch<WithOutcome>(base, b).then(follow), onSuccess: inv }),
    addSoftware: useMutation({ mutationFn: (b: Omit<AddDeviceInput, 'name' | 'ip'>) => api.post<WithOutcome<{ kev_cves: number }>>(`${base}/software`, b).then(follow), onSuccess: inv }),
    removeSoftware: useMutation({ mutationFn: (sid: string) => api.del<WithOutcome>(`${base}/software/${encodeURIComponent(sid)}`).then(follow), onSuccess: inv }),
    setVersion: useMutation({ mutationFn: (b: { sid: string; version: string; confirm?: boolean }) => api.patch<WithOutcome<{ ok: true; changed?: boolean }>>(`${base}/software/${encodeURIComponent(b.sid)}`, { version: b.version, ...(b.confirm ? { confirm: true } : {}) }).then(follow), onSuccess: inv }),
    /** INV-41: the package release (and/or version) of a row; on a row a sensor or agent reported this is a person's correction. */
    correct: useMutation({ mutationFn: ({ sid, ...b }: { sid: string; version?: string; pkg_version?: string; confirm?: boolean }) => api.patch<WithOutcome<{ ok: true; changed?: boolean }>>(`${base}/software/${encodeURIComponent(sid)}`, b).then(follow), onSuccess: inv }),
    /** INV-60: a person's answer about the system a software line runs on (a platform question's choice: `is` the system, `not` the
     *  systems it does not run on); {} clears it; `replace` sets exactly it (an Undo sending back `previous`). A correction of the line,
     *  never of the device's OS. */
    platform: useMutation({ mutationFn: ({ sid, platform }: { sid: string; platform: { is?: string; not?: string[]; replace?: boolean } }) => api.patch<WithOutcome<{ ok: true; changed: boolean; previous?: { is?: string; not?: string[] } | null }>>(`${base}/software/${encodeURIComponent(sid)}`, { platform }).then(follow), onSuccess: inv }),
    /** INV-41 (6): the person says a row a scan, SNMP or an agent reported is not installed (its findings close); Clear = removeSoftware on the correction. */
    notInstalled: useMutation({ mutationFn: (sid: string) => api.patch<WithOutcome>(`${base}/software/${encodeURIComponent(sid)}`, { not_installed: true }).then(follow), onSuccess: inv }),
  }
}
/** INV-73: hide the note of a value a person entered that a newer reading replaced, for good (one hook per note, not per row). */
export function useDismissReplaced(id: string) {
  const inv = useInvalidate(id)
  return useMutation({ mutationFn: (rid: string) => api.post(`/inventory/devices/${encodeURIComponent(id)}/replaced/${encodeURIComponent(rid)}/dismiss`), onSuccess: inv })
}
/** Turn the network scan or the SNMP reads of one device on or off (admin); the answer is both, the default resolved. */
export function useDeviceSources(id: string) {
  const inv = useInvalidate(id)
  return useMutation({
    mutationFn: (b: SourcesInput) => api.put<WithOutcome<SourcesState>>(`/inventory/devices/${encodeURIComponent(id)}/sources`, b).then(follow), onSuccess: inv,
  })
}
/** #829: every pair of devices that may be one machine; one cached read for the To review hints and the `possible:same` filter. */
export const usePossibleSame = () => useQuery({ queryKey: ['inventory', 'possible-same'], queryFn: () => api.get<SamePairs>('/inventory/possible-same'), retry: false })
/** What merging `from` into `into` would do (admin): both sides, what moves, the fields that differ and the refusal; nothing
 *  changes. Read again whenever the kept device or the devices change. */
export const useMergePreview = (into: string, from: string[], enabled = true) => useQuery({
  queryKey: ['inventory', 'merge-preview', into, from.join(',')], retry: false, enabled: enabled && !!into && from.length > 0,
  // the last answer stays while the next is read (another device kept), so the dialog does not empty under the person's choice
  placeholderData: (prev) => prev,
  queryFn: () => api.get<MergePreview>(`/inventory/devices/${encodeURIComponent(into)}/merge-preview?from=${encodeURIComponent(from.join(','))}`),
})
/** #829: Merge (every device of `from` joins `into` and is gone, in one step) and Keep separate, admin only. After a merge the
 *  devices that went are not read again (their page would answer 404 while it navigates away); every other inventory, feeds and
 *  findings query is. */
export function useSameDevice() {
  const qc = useQueryClient()
  const refresh = (gone: string[] = []) => Promise.all([
    // not the devices that went (their page would answer 404) nor the merge preview (the dialog closes)
    qc.invalidateQueries({ queryKey: ['inventory'], predicate: (q) => q.queryKey[1] !== 'merge-preview' && !(q.queryKey[1] === 'device' && gone.includes(String(q.queryKey[2]))) }),
    qc.invalidateQueries({ queryKey: ['feeds'] }), qc.invalidateQueries({ queryKey: ['findings'] }),
  ])
  return {
    merge: useMutation({
      mutationFn: ({ into, from, fields }: { into: string; from: string[]; fields?: MergeChoice }) =>
        api.post<WithOutcome<{ id: string }>>(`/inventory/devices/${encodeURIComponent(into)}/merge`, (fields ? { from, fields } : { from }) satisfies MergeInput).then(follow),
      onSuccess: (_r, v) => {
        for (const f of v.from) qc.removeQueries({ queryKey: ['inventory', 'device', f], exact: true, type: 'inactive' })
        return refresh(v.from)
      },
      // #876 r1: a device gone meanwhile (404) or devices the box now tells apart (409): read the devices, the preview and the pairs
      // again, so nothing offers what no longer exists (the dialog keeps the words).
      onError: (e, v) => {
        if (!(e instanceof ApiError) || (e.status !== 404 && e.status !== 409)) return
        for (const id of [v.into, ...v.from]) void qc.invalidateQueries({ queryKey: ['inventory', 'device', id], exact: true })
        void qc.invalidateQueries({ queryKey: ['inventory', 'merge-preview'] })
        void qc.invalidateQueries({ queryKey: ['inventory', 'devices'], exact: true })
        void qc.invalidateQueries({ queryKey: ['inventory', 'possible-same'], exact: true })
      },
    }),
    keepSeparate: useMutation({
      mutationFn: ({ id, other }: { id: string } & KeepSeparateInput) => api.post(`/inventory/devices/${encodeURIComponent(id)}/keep-separate`, { other } satisfies KeepSeparateInput),
      onSuccess: () => refresh(),
    }),
  }
}
/** Split one address off a device (admin): that interface becomes a device of its own; the answer is the new device. */
export function useSplitAddress(id: string) {
  const inv = useInvalidate(id)
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (address: string) => api.post<WithOutcome<{ id: string }>>(`/inventory/devices/${encodeURIComponent(id)}/split`, { address } satisfies SplitInput).then(follow),
    onSuccess: inv,
    // an address gone meanwhile (404) or one that may no longer be split (409): read the device again, so the list is the box's
    onError: (e) => { if (e instanceof ApiError && (e.status === 404 || e.status === 409)) void qc.invalidateQueries({ queryKey: ['inventory', 'device', id], exact: true }) },
  })
}
export function useNotifyNew() {
  const inv = useInvalidate()
  return useMutation({ mutationFn: (enabled: boolean) => api.put('/inventory/notify-new', { enabled }), onSuccess: inv })
}
export function useSaveSettings() {
  const inv = useInvalidate()
  // The toast is here (not in the form's callback): after saving, refreshing the settings changes the form's `key`, so the form is rebuilt and its callback never runs.
  return useMutation({
    mutationFn: (b: SettingsInput) => api.put<SettingsSaved>('/inventory/settings', b),
    onSuccess: async (r) => {
      await loadNamespaces('inventory') // the form may be on another feature's page: its words before the toast
      toast.success(r.adjusted.length ? i18n.t('inventory:network.savedAdjusted', { list: r.adjusted.map((a) => `${a.from} → ${a.to}`).join(', ') }) : i18n.t('inventory:network.saved'))
      await inv()
    },
    // review #860 r2 L2: the block changed since the page loaded (another admin, an inline add): read it again, so the form shows
    // the current values and its version; the toast outlives the form, which is built again on the new values
    onError: async (e) => {
      if (e instanceof ApiError && e.code === 'safety_changed') {
        await loadNamespaces('inventory')
        toast.error(i18n.t('inventory:network.changedElsewhere'))
        await inv()
      }
    },
  })
}
/** Add one range to the scan scope without sending the whole block (#860, append-only): the ranges and confirmation the dialog showed
 *  go back with it, so a change made meanwhile is a 409 scope_changed instead of being overwritten. */
export function useAddScopeRange() {
  const inv = useInvalidate()
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (b: { range: string; confirm: boolean; shown_ranges: string[]; shown_confirmed_at: string | null }) => api.post('/scanning/safety/ranges', b),
    onSettled: async () => { await Promise.all([inv(), qc.invalidateQueries({ queryKey: ['scanning'] })]) },
  })
}
export function useAgentActions() {
  const inv = useInvalidate()
  return {
    create: useMutation({ mutationFn: (b: { name: string; kind?: AgentKind; expires_in_days?: number; device_id?: string }) => api.post<CreateTokenResult>('/inventory/agents/tokens', b), onSuccess: inv }),
    /** Every token no machine enrolled with goes; tokens with machines stay. */
    removeUnused: useMutation({ mutationFn: () => api.post<{ removed: number }>('/inventory/agents/tokens/remove-unused'), onSuccess: inv }),
    revoke: useMutation({ mutationFn: (id: string) => api.del(`/inventory/agents/tokens/${encodeURIComponent(id)}`), onSuccess: inv }),
    /** One stale agent record goes (the token and the other machines stay); the device page reads the report again. */
    removeNode: useMutation({ mutationFn: (id: string) => api.del(`/inventory/agents/nodes/${encodeURIComponent(id)}`), onSuccess: inv }),
    /** Only the preview build has the mock API. */
    sampleToken: useMutation({ mutationFn: (id: string) => api.post<SampleResult>(`/inventory/agents/tokens/${encodeURIComponent(id)}/sample-data`), onSuccess: inv }),
  }
}
export function useWazuhActions() {
  const inv = useInvalidate()
  return {
    test: useMutation({ mutationFn: (b: WazuhInput) => api.post<WazuhTestResult>('/inventory/agents/wazuh/test', b) }),
    save: useMutation({ mutationFn: (b: WazuhInput) => api.put<WazuhConnection>('/inventory/agents/wazuh', b), onSuccess: inv }),
    disconnect: useMutation({ mutationFn: () => api.del('/inventory/agents/wazuh'), onSuccess: inv }),
    sample: useMutation({ mutationFn: () => api.post<SampleResult>('/inventory/agents/wazuh/sample-data'), onSuccess: inv }),
  }
}
/** one device's SNMP (set up per device; admin). `enabled` false while sensor-active is off (its routes answer 404 then). */
export const useDeviceSnmp = (id: string, enabled = true) =>
  useQuery({ queryKey: ['inventory', 'snmp', 'device', id], queryFn: () => api.get<DeviceSnmp>(`/inventory/snmp/devices/${encodeURIComponent(id)}`), retry: false, enabled })

/** set up or edit, copy from another device, remove, Check now. A check that gets an answer records it on the device, so it
 *  refreshes devices too. */
export function useDeviceSnmpActions(id: string) {
  const qc = useQueryClient()
  // a save or a check starts a new wait for the first read: the rows are read again for a while (useDeviceSourceRows)
  const inv = () => { snmpWaitSince.delete(id); return qc.invalidateQueries({ queryKey: ['inventory'] }) }
  const path = `/inventory/snmp/devices/${encodeURIComponent(id)}`
  return {
    save: useMutation({ mutationFn: (b: DeviceSnmpInput) => api.put<DeviceSnmp>(path, b), onSuccess: inv }),
    remove: useMutation({ mutationFn: () => api.del(path), onSuccess: inv }),
    check: useMutation({ mutationFn: () => api.post<SnmpCheckResult>(`${path}/check`, {}), onSuccess: inv }),
  }
}


/** INV-67: each applying source's field and what people answered about its values (the Recog card under the switch). */
export function useIdentityGates(enabled = true) {
  return useQuery({ queryKey: ['inventory', 'identity-gates'], queryFn: () => api.get<{ items: IdentityGate[] }>('/inventory/identity/gates'), enabled })
}
/** An admin lets a demoted field apply again (POST …/reset). */
export function useResetIdentityGate() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (g: Pick<IdentityGate, 'source' | 'field'>) => api.post<IdentityGate>(`/inventory/identity/gates/${g.source}/${g.field}/reset`),
    onSuccess: () => Promise.all([qc.invalidateQueries({ queryKey: ['inventory', 'identity-gates'] }), qc.invalidateQueries({ queryKey: ['inventory'] })]),
  })
}
