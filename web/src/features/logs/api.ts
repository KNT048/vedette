import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '@/lib/api'
import type { ActivityGroup, ActivityResponse, Digest, KnownResponse, LinesResponse, EventsResponse, EventWindow, IocPairs, LogSource, SiemConfig, SiemInput, SourceInput, SourceStorage, SourcesResponse, UnknownSendersResponse, LearnedView, LearnedWaiting, LearnedDo } from './types'

export const useSources = () => useQuery({ queryKey: ['logs', 'sources'], queryFn: () => api.get<SourcesResponse>('/logs/sources') })
// Operator and up (the addresses of dropped senders); refreshed with the rest of the page (query key under 'logs').
export const useUnknownSenders = (enabled: boolean) => useQuery({ queryKey: ['logs', 'unknown-senders'], queryFn: () => api.get<UnknownSendersResponse>('/logs/unknown-senders'), enabled })
export function useIgnoreSender() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (v: { ip: string; ignore: boolean }) => api.post<UnknownSendersResponse>('/logs/unknown-senders/ignore', v),
    onSuccess: (d) => qc.setQueryData(['logs', 'unknown-senders'], d),
  })
}
export const useDigest = () => useQuery({ queryKey: ['logs', 'digest'], queryFn: () => api.get<Digest>('/logs/digest') })

/** One page of the known-bad addresses reached or looked up, one row per device and destination; searched, ordered and paged by the box. */
export type BadQuery = { window: '24h' | '7d'; q: string; sort: 'last' | 'hits'; offset: number; limit: number }
export const badConnectionsUrl = (p: BadQuery) =>
  `/logs/bad-connections?window=${p.window}&q=${encodeURIComponent(p.q)}&sort=${p.sort}&offset=${p.offset}&limit=${p.limit}`
export const useBadConnections = (p: BadQuery) =>
  useQuery({ queryKey: ['logs', 'bad-connections', p], queryFn: () => api.get<IocPairs>(badConnectionsUrl(p)), placeholderData: keepPreviousData })

const eventsUrl = (p: { window: EventWindow; source: string; q: string }, cursor?: string) =>
  `/logs/events?window=${p.window}&source=${encodeURIComponent(p.source)}&q=${encodeURIComponent(p.q)}${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`
export const useEvents = (p: { window: EventWindow; source: string; q: string }) =>
  useQuery({
    queryKey: ['logs', 'events', p],
    queryFn: () => api.get<EventsResponse>(eventsUrl(p)),
    placeholderData: (prev) => prev,
  })
// The next step of a keyword search that stopped before the start of the window (S-LOG-1): the lines older than `cursor`.
export const fetchOlderEvents = (p: { window: EventWindow; source: string; q: string }, cursor: string) => api.get<EventsResponse>(eventsUrl(p, cursor))

function useInvalidating<V, R>(fn: (v: V) => Promise<R>) {
  const qc = useQueryClient()
  return useMutation({ mutationFn: fn, onSuccess: () => { void qc.invalidateQueries({ queryKey: ['logs'] }) } })
}

export const useAddSource = () => useInvalidating((v: SourceInput) => api.post<LogSource>('/logs/sources', v))
export const useEditSource = () => useInvalidating(({ id, ...v }: SourceInput & { id: string }) => api.put<LogSource>(`/logs/sources/${id}`, v))
export const useDeleteSource = () => useInvalidating((id: string) => api.del<void>(`/logs/sources/${id}`))
// How one source keeps its lines; id 'span' is the mirror port.
export const useSetSourceStorage = () => useInvalidating(({ id, ...v }: SourceStorage & { id: string }) => api.put<SourceStorage>(`/logs/sources/${id}/storage`, v))
// The shared limit of the kept logs of every source, in bytes; null = automatic.
export const useSetStorageLimit = () => useInvalidating((max_bytes: number | null) => api.put<{ max_bytes: number | null }>('/logs/storage-limit', { max_bytes }))

export const useSiem = () => useQuery({ queryKey: ['logs', 'siem'], queryFn: () => api.get<SiemConfig>('/logs/siem') })
export const useSaveSiem = () => useInvalidating((v: SiemInput) => api.put<SiemConfig>('/logs/siem', v))
export const useTestSiem = () => useInvalidating(() => api.post<{ ok: boolean; at: string; detail: string }>('/logs/siem/test'))

/** The diary: one page of what people and devices did, filtered and paged by the box. `story`: only the steps of that incident. */
export type ActivityQuery = { window: '24h' | '7d' | '30d'; type?: ActivityGroup; source?: string; story?: string; q?: string; offset: number; limit: number }
export const activityUrl = (p: ActivityQuery) => `/logs/activity?${new URLSearchParams(Object.entries(p).filter(([, v]) => v !== undefined && v !== '').map(([k, v]) => [k, String(v)]))}`
export const useActivity = (p: ActivityQuery) => useQuery({ queryKey: ['logs', 'activity', p], queryFn: () => api.get<ActivityResponse>(activityUrl(p)), placeholderData: keepPreviousData })
/** The stored line behind a row (`ref` is ActivityItem.line). */
export const useLine = (ref: string | null) => useQuery({ queryKey: ['logs', 'lines', ref], queryFn: () => api.get<LinesResponse>(`/logs/lines?refs=${encodeURIComponent(ref!)}`), enabled: !!ref })
export const useNotUs = () => useInvalidating((id: string) => api.post<void>(`/logs/activity/${encodeURIComponent(id)}/not-us`))
export const useKnown = (enabled: boolean) => useQuery({ queryKey: ['logs', 'known'], queryFn: () => api.get<KnownResponse>('/logs/known'), enabled })
export const useForgetKnown = () => useInvalidating((id: string) => api.del<void>(`/logs/known/${encodeURIComponent(id)}`))

/** What the box learned about reading the lines of one source. */
export const useLearned = (id: string) => useQuery({ queryKey: ['logs', 'learned', id], queryFn: () => api.get<LearnedView>(`/logs/sources/${id}/learned`) })
/** The sources about which something learned waits for a person. */
export const useLearnedWaiting = (enabled = true) => useQuery({ queryKey: ['logs', 'learned'], queryFn: () => api.get<LearnedWaiting>('/logs/learned'), enabled })
/** Read again whatever the answer: a refused decision means somebody else has decided, or something new waits. */
export function useDecideLearned(id: string) {
  const qc = useQueryClient()
  return useMutation({ mutationFn: (v: { do: LearnedDo; rules?: string[] }) => api.post<LearnedView>(`/logs/sources/${id}/learned`, v), onSettled: () => { void qc.invalidateQueries({ queryKey: ['logs'] }) } })
}
