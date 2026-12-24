import { keepPreviousData, useInfiniteQuery, useMutation, useQueries, useQuery, useQueryClient } from '@tanstack/react-query'
import { follow, type WithOutcome } from '@/lib/outcomeFollow'
import { api, isPreparing } from '@/lib/api'
import { PAGE_MAX } from './contract'
import type { AnsweredList, ApplyItem, Coverage, DeviceCards, FindingDetail, FindingRow, FirstMatchCheck, FixCards, HandledList, Overview, PossibleCheckRun, PossibleCheckState, PossibleCounts, PossibleList, PublicReview, Resolution, ReviewConfirmed, ReviewList, View } from './types'

/** GET /findings?asset=: one device's findings in every state, each with its history (what a version entry, "I updated it" or
 *  "Not installed" changed). */
export const useFindings = (asset: string, enabled = true) =>
  useQuery({ queryKey: ['findings', 'list', asset], enabled, queryFn: () => api.get<{ items: FindingRow[] }>(`/findings?asset=${encodeURIComponent(asset)}`) })

/** A public target's finding (`ext:…`) has no such detail: External exposure keeps it, and its View says all the box knows. */
export const isPublicFinding = (id: string) => id.startsWith('ext:')

export const useFinding = (id: string, enabled = true) =>
  useQuery({ queryKey: ['findings', 'detail', id], queryFn: () => api.get<FindingDetail>(`/findings/${encodeURIComponent(id)}`), retry: false, enabled: enabled && !isPublicFinding(id) })

/** Mitigation's writes on the finding page answer with the new detail; the lists that read the finding are read again. */
function useWrite<V>(id: string, fn: (v: V) => Promise<FindingDetail>) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: fn,
    onSuccess: (d) => {
      qc.setQueryData(['findings', 'detail', id], d)
      void qc.invalidateQueries({ queryKey: ['findings', 'list'] })
      void qc.invalidateQueries({ queryKey: ['findings', 'model'] })
    },
  })
}

export const useApplied = (id: string) =>
  useWrite<ApplyItem>(id, (item) => api.post<FindingDetail>(`/findings/${encodeURIComponent(id)}/applied`, { item }))

export const useAskAi = (id: string) =>
  useWrite<'explain' | 'mitigation-config'>(id, (skill) => api.post<FindingDetail>(`/findings/${encodeURIComponent(id)}/ai`, { skill }))

// ---- The findings model (contract.ts, "The findings model"): lists grouped on the server, handling, Home's overview.

/** A query string of the set values only, in a fixed order (one cache entry per list state). */
function qs(p: Record<string, string | number | undefined | null>): string {
  const q = new URLSearchParams()
  for (const [k, v] of Object.entries(p)) if (v !== undefined && v !== null && v !== '') q.set(k, String(v))
  const s = q.toString()
  return s ? `?${s}` : ''
}
/** A page of a server-paged list: offset and limit. */
export type Page = { offset: number; limit: number }
const model = (...k: unknown[]) => ['findings', 'model', ...k]

/** The Findings page's first lists answer from kept answers the box computes in the background: such a list is asked again every few
 *  seconds while its answer is a kept one a newer is computed for (stale), or while a box that never computed it prepares it (503
 *  findings_preparing). Any other list state answers computed, never stale. */
const PREPARING_MS = 2_000
const STALE_MS = 3_000
const keptPoll = (q: { state: { data?: unknown; error: unknown } }): number | false =>
  isPreparing(q.state.error) ? PREPARING_MS : (q.state.data as { stale?: boolean } | undefined)?.stale ? STALE_MS : false

/** By device: one card per device, its fix blocks inside; `ignored` lists only the ignored devices; `cve` keeps only that CVE's
 *  findings; `devices` (comma-separated, at most PAGE_MAX) only those devices. */
type DeviceFilter = { q?: string; status?: string; severity?: string; device?: string; devices?: string; cve?: string; ignored?: boolean }
const devicesPath = (f: DeviceFilter, page: Page) =>
  `/findings/devices${qs({ q: f.q, status: f.status, severity: f.severity, device: f.device, devices: f.devices, cve: f.cve, ignored: f.ignored ? 'true' : undefined, offset: page.offset, limit: page.limit })}`
export const useDeviceCards = (f: DeviceFilter, page: Page, enabled = true) => {
  const path = devicesPath(f, page)
  return useQuery({ queryKey: model('devices', path), queryFn: () => api.get<DeviceCards>(path), enabled, placeholderData: keepPreviousData, refetchInterval: keptPoll })
}
/** Every page of a paged list in one answer: the first page gives the total, the other pages are read after it. */
async function allPages<T extends { items: unknown[]; total: number }>(pathOf: (page: Page) => string): Promise<T> {
  const first = await api.get<T & { stale?: boolean }>(pathOf({ offset: 0, limit: PAGE_MAX }))
  const items = [...first.items]
  let stale = first.stale === true
  for (let offset = PAGE_MAX; offset < first.total; offset += PAGE_MAX) {
    const page = await api.get<T & { stale?: boolean }>(pathOf({ offset, limit: PAGE_MAX }))
    items.push(...page.items)
    stale ||= page.stale === true
  }
  return stale ? { ...first, items, stale } : { ...first, items }
}
/** Open findings per device for these devices, however many: By device filtered by device ids, PAGE_MAX ids a request. */
export const useOpenFindingsOf = (ids: readonly string[], enabled = true) => {
  const sorted = [...new Set(ids)].sort()
  return useQuery({
    queryKey: model('devices', 'open-of', sorted.join(',')),
    enabled: enabled && sorted.length > 0,
    queryFn: async () => {
      const out = new Map<string, number>()
      for (let i = 0; i < sorted.length; i += PAGE_MAX) {
        const page = await api.get<DeviceCards>(devicesPath({ devices: sorted.slice(i, i + PAGE_MAX).join(',') }, { offset: 0, limit: PAGE_MAX }))
        for (const c of page.items) out.set(c.device.id, c.findings)
      }
      return out
    },
    refetchInterval: keptPoll,
  })
}
/** A server-paged list read one page after another ("Show more"): the pages so far, the next offset while the server has more. */
function usePaged<T extends { items: unknown[]; total: number }>(kind: string, pathOf: (page: Page) => string, size: number, enabled: boolean) {
  const first = pathOf({ offset: 0, limit: size })
  return useInfiniteQuery({
    queryKey: model(kind, 'paged', first),
    enabled,
    initialPageParam: 0,
    queryFn: ({ pageParam }) => api.get<T & { stale?: boolean }>(pathOf({ offset: pageParam, limit: size })),
    getNextPageParam: (last, pages) => { const n = pages.reduce((s, p) => s + p.items.length, 0); return n < last.total && last.items.length > 0 ? n : undefined },
    placeholderData: keepPreviousData,
    refetchInterval: (q) => (isPreparing(q.state.error) ? PREPARING_MS : q.state.data?.pages.some((p) => p.stale) ? STALE_MS : false),
  })
}
/** By device, page after page (Findings › Open, by device). */
export const useDevicePages = (f: DeviceFilter, size: number, enabled = true) => usePaged<DeviceCards>('devices', (p) => devicesPath(f, p), size, enabled)
/** By fix, page after page (Findings › Open, by fix). */
export const useFixPages = (f: { q?: string; status?: string; severity?: string }, size: number, enabled = true) =>
  usePaged<FixCards>('fixes', (p) => `/findings/fixes${qs({ q: f.q, status: f.status, severity: f.severity, offset: p.offset, limit: p.limit })}`, size, enabled)
/** The CVE rows of one fix across its devices, under the same search, status and severity: the devices' cards, PAGE_MAX devices a request,
 *  the next devices read only when the person asks for more rows than are loaded (a fix on hundreds of devices stays one request). */
export const useFixRows = (ids: readonly string[], f: { q?: string; status?: string; severity?: string }, enabled = true) =>
  useInfiniteQuery({
    queryKey: model('devices', 'fix-rows', ids.join(','), f.q ?? '', f.status ?? '', f.severity ?? ''),
    enabled: enabled && ids.length > 0,
    initialPageParam: 0,
    queryFn: ({ pageParam }) => api.get<DeviceCards>(devicesPath({ devices: ids.slice(pageParam, pageParam + PAGE_MAX).join(','), q: f.q, status: f.status, severity: f.severity }, { offset: 0, limit: PAGE_MAX })),
    getNextPageParam: (_last, pages) => (pages.length * PAGE_MAX < ids.length ? pages.length * PAGE_MAX : undefined),
    refetchInterval: (q) => (q.state.data?.pages.some((p) => p.stale) ? STALE_MS : false),
  })
export const useFixCards = (f: { q?: string; status?: string }, page: Page, enabled = true) => {
  const path = `/findings/fixes${qs({ q: f.q, status: f.status, offset: page.offset, limit: page.limit })}`
  return useQuery({ queryKey: model('fixes', path), queryFn: () => api.get<FixCards>(path), enabled, placeholderData: keepPreviousData, refetchInterval: keptPoll })
}
/** The questions answered "not affected": each can be asked again (useUnanswer). */
export const useAnswered = (f: { device?: string }, page: Page, enabled = true) => {
  const path = `/findings/answered${qs({ device: f.device, offset: page.offset, limit: page.limit })}`
  return useQuery({ queryKey: model('answered', path), queryFn: () => api.get<AnsweredList>(path), enabled, placeholderData: keepPreviousData })
}
export const useHandledList = (f: { q?: string; resolution?: string; device?: string; from?: string; corrections?: boolean }, page: Page, enabled = true) => {
  const path = `/findings/handled${qs({ q: f.q, resolution: f.resolution, device: f.device, from: f.from, corrections: f.corrections ? 'true' : undefined, offset: page.offset, limit: page.limit })}`
  return useQuery({ queryKey: model('handled', path), queryFn: () => api.get<HandledList>(path), enabled, placeholderData: keepPreviousData })
}
/** The open findings of one CVE on every device, each with its device and the fix block it is in: By device filtered by the CVE,
 *  every page. */
export const useCveFindings = (cve: string, enabled = true) => {
  const q = useQuery({ queryKey: model('devices', 'cve', cve), enabled, queryFn: () => allPages<DeviceCards>((p) => devicesPath({ cve }, p)), refetchInterval: keptPoll })
  const hits = q.data?.items.flatMap((card) => card.blocks.flatMap((block) => block.findings.map((finding) => ({ device: card.device, block, finding })))) ?? []
  return { query: q, hits }
}
/** How many open findings one CVE has on all devices (By device filtered by the CVE: its total, one small request). */
export const useCveOpenCount = (cve: string, enabled = true): number | undefined =>
  useDeviceCards({ cve }, { offset: 0, limit: 1 }, enabled).data?.findings
export const useOverview = (enabled = true) =>
  useQuery({ queryKey: model('overview'), queryFn: () => api.get<Overview>('/findings/overview'), enabled })

/** Every finding read (lists, views, Home, the device page) is read again after a change; External exposure's too, since closing a
 *  public target's finding closes its scan results there. */
function useModelWrite<V, R>(fn: (v: V) => Promise<R>) {
  const qc = useQueryClient()
  return useMutation({ mutationFn: fn, onSuccess: () => { for (const k of ['findings', 'inventory', 'exposure']) void qc.invalidateQueries({ queryKey: [k] }) } })
}
/** The handle request: findings of one device, by ids or by one of its fixes. `exclude_exploited`: a bulk offer leaves out, when it is
 *  written, the findings that are exploited or under attack by then (counted in the answer's `exploited`). */
export type HandleInput = ({ ids: string[] } | { device: string; fix: string; software?: string }) & {
  resolution: Resolution; note: string; until?: string; review?: string; confirm?: boolean; exclude_exploited?: boolean
  /** Mitigated: the TCP ports the measure closes (of useMitigationPorts); [] none; absent: every open port of each line. */
  ports?: number[]
}
/** `ports`: on a mitigation, the ports the handled findings are checked on ([] none: any network sighting counts). */
export const useHandle = () => useModelWrite((v: HandleInput) => api.post<{ handled: number; skipped: number; exploited: number; ports?: number[] }>('/findings/handle', v))
/** An open TCP port the lines of some findings answer on: what Mitigated offers as a port the measure closes. */
export type MarkPort = { port: number; software: string; findings: number; seen_at: string; marked: boolean }
/** The open TCP ports of the findings' lines (one device), read when Mitigated is chosen; a read sent as POST for its list of ids.
 *  `remark`: they are all marked mitigated already, and each port's `marked` says whether the mark watches it. */
export const useMitigationPorts = (ids: readonly string[], enabled: boolean) => {
  const key = [...ids].sort()
  return useQuery({ queryKey: ['findings', 'mitigation-ports', key], enabled: enabled && key.length > 0, retry: false, staleTime: 30_000,
    queryFn: () => api.post<{ read: boolean; remark: boolean; ports: MarkPort[] }>('/findings/mitigation-ports', { ids: key }) })
}
export const useReopen = () => useModelWrite((v: { id: string; note: string }) => api.post<View>(`/findings/${encodeURIComponent(v.id)}/reopen`, { note: v.note }))
export const useVerify = () => useModelWrite((v: { id: string; note: string }) => api.post<View>(`/findings/${encodeURIComponent(v.id)}/verify`, { note: v.note }))
export const useUnverify = () => useModelWrite((v: { id: string }) => api.post<View>(`/findings/${encodeURIComponent(v.id)}/unverify`, {}))
export const useAnswer = () => useModelWrite((v: { id: string; answer: 'affected' | 'not_affected'; note: string }) =>
  api.post<WithOutcome<{ finding: string | null }>>(`/findings/questions/${encodeURIComponent(v.id)}/answer`, { answer: v.answer, note: v.note }).then(follow))
/** Ignore (bypass): every open question of a device, or of one software line of it, answered "not affected" at once. */
export const useIgnoreQuestions = () => useModelWrite((v: { device: string; software?: string; note: string }) =>
  api.post<WithOutcome<{ answered: number }>>('/findings/questions/ignore', v).then(follow))
/** Accept the risk of a device, a software line of it or one question of that line, until a day (the findings open again after it). */
export const useAcceptRiskQuestions = () => useModelWrite((v: { device: string; software?: string; question?: string; note: string; until: string }) =>
  api.post<WithOutcome<{ questions: number; findings: number }>>('/findings/questions/accept-risk', v).then(follow))
/** Mark a device, a software line of it or one question of that line mitigated, with the measure and a review day: the CVEs are recorded
 *  as affecting it, handled as mitigated (still affected, not closed). */
export const useMitigateQuestions = () => useModelWrite((v: { device: string; software?: string; question?: string; note: string; review?: string }) =>
  api.post<WithOutcome<{ questions: number; findings: number; review: string }>>('/findings/questions/mitigate', v).then(follow))
export const useUnanswer = () => useModelWrite((v: { id: string }) => api.post<WithOutcome<{ id: string }>>(`/findings/questions/${encodeURIComponent(v.id)}/unanswer`, {}).then(follow))
/** A view of one finding: its status, the reasons of its urgency and how it is known, as every list row says them. */
export const useView = (id: string, enabled = true) =>
  useQuery({ queryKey: model('view', id), queryFn: () => api.get<View>(`/findings/${encodeURIComponent(id)}/view`), enabled, retry: false })
/** By finding, the other CVEs the scan results behind a public finding name (View.public.others, read with the views, cached as
 *  useView's): closing the finding closes those results, so their findings at that place close too. None for findings of the box. */
export function usePublicOthers(ids: readonly string[]): ReadonlyMap<string, readonly string[]> {
  const asked = ids.filter(isPublicFinding)
  const views = useQueries({ queries: asked.map((id) => ({
    queryKey: model('view', id), queryFn: () => api.get<View>(`/findings/${encodeURIComponent(id)}/view`), retry: false,
  })) })
  return new Map(asked.map((id, i) => [id, views[i]?.data?.public?.others ?? []]))
}
/** Needs review's public group: the public targets' exploited CVEs whose evidence does not prove the flaw, read whole. */
export const usePublicReview = (enabled = true) =>
  useQuery({ queryKey: model('public-review'), queryFn: () => api.get<PublicReview>('/findings/public-review'), enabled, refetchInterval: keptPoll })

// ---- Possible findings: the CVEs Vedette cannot decide, counted apart from the open findings (GET /findings/possible).

/** Every possible CVE (of one device when `device` is set) in one answer, every page; `state` one state (settled is only read
 *  when asked for). */
export const useAllPossible = (f: { device?: string; state?: 'possible' | 'proposal' | 'settled' }, enabled = true) =>
  useQuery({
    queryKey: model('possible', 'all', f.device ?? '', f.state ?? ''), enabled,
    queryFn: () => allPages<PossibleList>((p) => `/findings/possible${qs({ device: f.device, state: f.state, offset: p.offset, limit: p.limit })}`),
    refetchInterval: keptPoll,
  })
/** The possible counts of one device (or of every device) only: one small request. */
export const usePossibleCounts = (device: string | undefined, enabled = true) =>
  useQuery({ queryKey: model('possible', 'counts', device ?? ''), enabled, queryFn: () => api.get<PossibleList>(`/findings/possible${qs({ device, limit: 1 })}`), select: (d) => d.counts, refetchInterval: keptPoll })
/** The CVE rows Needs review lists for these counts (its state chips together): the possible CVEs with the AI's suggestions among them,
 *  those reported only for an older build, those waiting for the distribution (the ones the distribution is still triaging as one line
 *  per release, their exploited CVEs one by one), those an update their line already needs covers, and one item per line with no version.
 *  The tab's badge on Findings and on a device page is this number, so it never says less than the list below it shows. */
export const reviewRows = (c: PossibleCounts) => {
  // the items a count line stands for are one row (a line per distribution and release); the exploited ones, and the other waiting items, are rows of their own
  const inLines = c.distro_waiting.reduce((n, g) => n + g.rows, 0)
  const lines = c.distro_waiting.filter((g) => g.rows > 0).length
  // a line with no version is one item, whatever the CVEs its version would decide
  return c.possible + c.older_build + c.deferred + (c.distro_pending - inLines) + lines + c.version_waiting.filter((w) => !w.skipped).length
}
/** Whether a check can run and how the last one stands; read again every 2 s while one runs. */
export const usePossibleCheck = (enabled = true) =>
  useQuery({
    queryKey: ['findings', 'possible-check'], enabled, queryFn: () => api.get<PossibleCheckState>('/findings/possible/check'),
    refetchInterval: (q) => (q.state.data?.run?.running ? 2000 : false),
  })
export const useStartPossibleCheck = () => {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (v: { device?: string }) => api.post<PossibleCheckRun>('/findings/possible/check', v.device ? { device: v.device } : {}),
    onSuccess: (run) => { qc.setQueryData<PossibleCheckState>(['findings', 'possible-check'], (s) => (s ? { ...s, run } : s)) },
    onSettled: () => { void qc.invalidateQueries({ queryKey: ['findings', 'possible-check'] }) },
  })
}
export const useConfirmProposal = () => useModelWrite((v: { id: string }) => api.post<WithOutcome<{ finding: string | null }>>(`/findings/possible/${encodeURIComponent(v.id)}/confirm`, {}).then(follow))
export const useRejectProposal = () => useModelWrite((v: { key: string }) => api.post<WithOutcome<{ ok: true }>>(`/findings/possible/checks/${encodeURIComponent(v.key)}/reject`, {}).then(follow))
/** Not this product: the AI's identification of a finding's software was wrong (every device with the software, audited). */
export const useRejectIdentity = () => useModelWrite((v: { id: string }) => api.post<WithOutcome<{ ok: true }>>(`/findings/${encodeURIComponent(v.id)}/identity/reject`, {}).then(follow))
/** Confirm product: this software line is the product its package metadata names (this line only, audited). */
export const useConfirmIdentity = () => useModelWrite((v: { id: string }) => api.post<WithOutcome<{ ok: true }>>(`/findings/${encodeURIComponent(v.id)}/identity/confirm`, {}).then(follow))
/** Undo of Confirm product. */
export const useUnconfirmIdentity = () => useModelWrite((v: { id: string }) => api.post<WithOutcome<{ ok: true }>>(`/findings/${encodeURIComponent(v.id)}/identity/unconfirm`, {}).then(follow))

// ---- Review AI answers: the AI's "not affected" answers, which close nothing until a person confirms them.

/** Every AI "not affected" answer waiting for a person, every page (the screen filters them in place, so its filters list every
 *  device and software line that has one). */
export const useReview = (enabled = true) =>
  useQuery({
    queryKey: model('review', 'all'), enabled,
    queryFn: () => allPages<ReviewList>((p) => `/findings/review${qs({ offset: p.offset, limit: p.limit })}`),
    refetchInterval: keptPoll,
  })
/** How many AI answers wait for review (one small request): the count Maybe affected leaves out and Review AI answers lists. */
export const useReviewTotal = (enabled = true) =>
  useQuery({ queryKey: model('review', 'total'), enabled, queryFn: () => api.get<ReviewList>('/findings/review?limit=1'), select: (d) => d.total, refetchInterval: keptPoll })
/** Confirm AI answers at once: an exploited CVE is confirmed only when `include_exploited` names it. */
export const useConfirmReview = () => useModelWrite((v: { ids: string[]; include_exploited?: string[] }) => api.post<WithOutcome<ReviewConfirmed>>('/findings/review/confirm', v).then(follow))

/** GET /findings/coverage (admin): the decision coverage of the last match pass (Settings → Diagnostics). */
export const useCoverage = (enabled = true) => useQuery({ queryKey: ['findings', 'coverage'], enabled, queryFn: () => api.get<Coverage>('/findings/coverage') })

/** GET /findings/devices/{id}/first-match: the AI check of each line of the device whose first match found no CVE (empty when none). */
export const useFirstMatch = (device: string, enabled = true) =>
  useQuery({ queryKey: ['findings', 'first-match', device], enabled, queryFn: () => api.get<{ checks: FirstMatchCheck[] }>(`/findings/devices/${encodeURIComponent(device)}/first-match`) })

/** Skip (true) or bring back the version prompt of one line (POST /findings/version-skip, operator); software '' is the firmware. */
export const useSkipVersion = () =>
  useModelWrite((v: { device: string; software: string; skip: boolean }) => api.post<{ skipped: boolean }>('/findings/version-skip', v))

/** Hide (true) or show again the "can't check yet" marker of a device and its count on Home (POST …/check-mute, operator): a light
 *  mute, matching is untouched; it clears itself when a version or another software line arrives. The device lists and Home read again. */
export const useCheckMute = (device: string) =>
  useModelWrite((muted: boolean) => api.post<{ muted: boolean }>(`/findings/devices/${encodeURIComponent(device)}/check-mute`, { muted }))
