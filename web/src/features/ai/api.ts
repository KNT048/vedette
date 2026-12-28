import { keepPreviousData, useMutation, useMutationState, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '@/lib/api'
import type { AiConfigView, AiJob, AiProfile, AskResult, Assignments, Conversation, ConversationDetail, ConfigInput, ExplainResult, LogCheck, LogLearn, LogModelTest, LogWatch, NewsResult, AiRun, ActivityList, ActivityResult, ActivitySettings, ActivityVerify, AskConnection, AskConnectionsView, AskProgress, AskSuggestion, ProfileInput, ModelsInput, ModelsResult, TestInput, TestResult, Usage } from './types'

/** enabled false: not asked (the AI module is off, so /ai/config is 404). */
export const useAiConfig = (enabled = true) => useQuery({ queryKey: ['ai', 'config'], queryFn: () => api.get<AiConfigView>('/ai/config'), enabled })

function useInvalidateAi() {
  const qc = useQueryClient()
  return () => { void qc.invalidateQueries({ queryKey: ['ai'] }) }
}
// An AI call blocked by a cap still writes one log line, so refresh on error too.

export function useSaveConfig() {
  const done = useInvalidateAi()
  return useMutation({ mutationFn: (b: ConfigInput) => api.put<AiConfigView>('/ai/config', b), onSuccess: done })
}
/** Resume background jobs paused by the hourly safety limit (admin). */
export function useResumeBackground() {
  const done = useInvalidateAi()
  return useMutation({ mutationFn: () => api.post<{ resumed: boolean }>('/ai/pause/resume'), onSuccess: done })
}
export const useProfiles = (enabled = true) => useQuery({ queryKey: ['ai', 'profiles'], queryFn: () => api.get<{ items: AiProfile[] }>('/ai/profiles'), enabled })
export function useSaveProfile() {
  const done = useInvalidateAi()
  // gcTime 0: the variables hold the API key; nothing keeps them once the dialog is gone
  return useMutation({ mutationFn: (b: ProfileInput) => (b.id ? api.put<AiProfile>(`/ai/profiles/${encodeURIComponent(b.id)}`, b) : api.post<AiProfile>('/ai/profiles', b)), onSuccess: done, gcTime: 0 })
}
export function useRemoveProfile() {
  const done = useInvalidateAi()
  return useMutation({ mutationFn: (id: string) => api.del<{ cleared_jobs: AiJob[] }>(`/ai/profiles/${encodeURIComponent(id)}`), onSuccess: done })
}
export function useTestProfile() {
  const done = useInvalidateAi()
  // a failed test of a saved profile is its last test too (S-AI-1): refresh the list either way
  return useMutation({ mutationFn: (b: TestInput) => api.post<TestResult>('/ai/profiles/test', b), onSettled: done, gcTime: 0 })
}
/** The box asks the provider which models it offers. gcTime 0: the variables hold the API key. */
export const useListModels = () => useMutation({ mutationFn: (b: ModelsInput) => api.post<ModelsResult>('/ai/profiles/models', b), gcTime: 0 })
export const useAssignments = () => useQuery({ queryKey: ['ai', 'assignments'], queryFn: () => api.get<Assignments>('/ai/assignments') })
export function useSaveAssignments() {
  const done = useInvalidateAi()
  return useMutation({ mutationFn: (b: Assignments) => api.put<Assignments>('/ai/assignments', b), onSuccess: done })
}
export const fetchSuggestion = (internalOnly: boolean) => api.get<Assignments>(`/ai/assignments/suggestion?internal_only=${internalOnly}`)

/** enabled false (every read below): not asked while the AI module is off, when its routes are 404 (S-CORE-9). */
export const useUsage = (enabled = true) => useQuery({ queryKey: ['ai', 'usage'], queryFn: () => api.get<Usage>('/ai/usage'), enabled })
export const useRuns = () => useQuery({ queryKey: ['ai', 'runs'], queryFn: () => api.get<{ items: AiRun[] }>('/ai/runs') })
/** The signed-in person's own conversations, the most recently used first (S-AI-5). */
export const useConversations = (enabled = true) => useQuery({ queryKey: ['ai', 'conversations'], queryFn: () => api.get<{ items: Conversation[] }>('/ai/conversations'), enabled })
export const useConversation = (id: string | null) =>
  useQuery({ queryKey: ['ai', 'conversations', id], queryFn: () => api.get<ConversationDetail>(`/ai/conversations/${encodeURIComponent(id!)}`), enabled: !!id })

export interface AskInput {
  question: string; conversation_id?: string; progress_id?: string; about?: { kind: 'device' | 'finding' | 'incident'; id: string }
  /** Stop aborts it, also from a page opened after the question was asked. Not part of the request body. */
  abort: AbortController
}

/** Where the tab keeps a question that is not answered yet. */
export const ASK_DRAFT = 'vedette.ask.draft'
const ASKING = ['ai', 'asking']
/** The question that is running now, asked from this page or before the person left it; null when none is. */
export function useAsking(): AskInput | null {
  const live = useMutationState({ filters: { mutationKey: ASKING, status: 'pending' }, select: (m) => m.state.variables as AskInput })
  return live.find((v) => !v.abort.signal.aborted) ?? null
}

/** A question, as a new conversation or the next turn of one (conversation_id). */
export function useAsk(over: (v: AskInput, r: AskResult | null) => void) {
  const done = useInvalidateAi()
  return useMutation({
    mutationKey: ASKING,
    mutationFn: ({ abort, ...b }: AskInput) => api.post<AskResult>('/ai/ask', b, { signal: abort.signal }),
    // here and not in mutate(): these run also when the person has left the page
    onSettled: (r, _error, v) => { void done(); if (!v.abort.signal.aborted) over(v, r ?? null) },
  })
}

/** The steps of a running question, read every 700 ms while this is mounted. 404 (not started yet, or over) is silent. */
export const useProgress = (id: string) =>
  useQuery({ queryKey: ['ai', 'progress', id], queryFn: () => api.get<AskProgress>(`/ai/ask/progress/${encodeURIComponent(id)}`), refetchInterval: 700, retry: false, gcTime: 0 })

/** Up to three questions worth asking now, from the state of the box (no AI call). A failure shows none. */
export const useSuggestions = (enabled: boolean) =>
  useQuery({ queryKey: ['ai', 'suggestions'], queryFn: () => api.get<{ items: AskSuggestion[] }>('/ai/ask/suggestions'), enabled, retry: false })

export function useDeleteConversation() {
  const done = useInvalidateAi()
  return useMutation({ mutationFn: (id: string) => api.del<{ deleted: number }>(`/ai/conversations/${encodeURIComponent(id)}`), onSuccess: done })
}

export const useCveCached = (cve: string) =>
  useQuery({ queryKey: ['ai', 'cve', cve], queryFn: () => api.get<{ explain: ExplainResult | null; news: NewsResult | null }>(`/ai/cve/${encodeURIComponent(cve)}/cached`) })

export function useExplain(cve: string) {
  const done = useInvalidateAi()
  return useMutation({ mutationFn: () => api.post<ExplainResult>(`/ai/cve/${encodeURIComponent(cve)}/explain`), onSettled: done })
}
export function useNews(cve: string) {
  const done = useInvalidateAi()
  return useMutation({ mutationFn: () => api.post<NewsResult>(`/ai/cve/${encodeURIComponent(cve)}/news`), onSettled: done })
}

// ---- The AI on the logs (S-AI-4, S-ALERT-3): the watch, the check of an incident, the test of a model.
/** How often the page asks again while the box works on an answer. */
export const LOG_POLL_MS = 5000

/** The watch and its notes, newest first; asked again while a look runs. */
export const useLogWatch = (offset: number, limit: number, enabled = true) => useQuery({
  queryKey: ['ai', 'logs', 'watch', offset, limit], queryFn: () => api.get<LogWatch>(`/ai/logs/watch?offset=${offset}&limit=${limit}`), enabled, placeholderData: keepPreviousData,
  // while a look runs; and, while one waits to be tried again, when that is due (asked again at least once a minute)
  refetchInterval: (q) => {
    const d = q.state.data
    if (d?.busy) return LOG_POLL_MS
    return d?.retry ? Math.min(Math.max(Date.parse(d.retry.at) - Date.now(), LOG_POLL_MS), 60_000) : false
  },
})
export function useLookNow() {
  const done = useInvalidateAi()
  return useMutation({ mutationFn: () => api.post<LogWatch>('/ai/logs/watch'), onSettled: done })
}
const checkKey = (story: string) => ['ai', 'logs', 'check', story]
/** What the AI found on one story; asked again while its check waits or runs, and no more once the page is left. */
export const useLogCheck = (story: string, enabled: boolean) => useQuery({
  queryKey: checkKey(story), queryFn: () => api.get<LogCheck>(`/ai/logs/checks/${encodeURIComponent(story)}`), enabled,
  refetchInterval: (q) => (q.state.data?.state === 'waiting' || q.state.data?.state === 'running' ? LOG_POLL_MS : false),
})
export function useCheckNow(story: string) {
  const qc = useQueryClient()
  return useMutation({ mutationFn: () => api.post<LogCheck>(`/ai/logs/checks/${encodeURIComponent(story)}`), onSuccess: (d) => qc.setQueryData(checkKey(story), d) })
}
const learnKey = (source: string) => ['ai', 'logs', 'learn', source]
/** The newest run in which the AI reads a source's lines to learn how to read them; asked again while it waits or runs. */
export const useLogLearn = (source: string, enabled: boolean) => useQuery({
  queryKey: learnKey(source), queryFn: () => api.get<LogLearn>(`/ai/logs/learn/${encodeURIComponent(source)}`), enabled,
  refetchInterval: (q) => (q.state.data?.state === 'waiting' || q.state.data?.state === 'running' ? LOG_POLL_MS : false),
})
export function useLearnNow(source: string) {
  const qc = useQueryClient()
  return useMutation({ mutationFn: (since: string | null) => api.post<LogLearn>(`/ai/logs/learn/${encodeURIComponent(source)}`, { since }), onSuccess: (d) => qc.setQueryData(learnKey(source), d) })
}
/** The test of each model that would read the logs; asked again while one runs. */
export const useLogTests = (enabled = true) => useQuery({
  queryKey: ['ai', 'logs', 'tests'], queryFn: () => api.get<{ profiles: Record<string, LogModelTest> }>('/ai/logs/test'), enabled,
  refetchInterval: (q) => (Object.values(q.state.data?.profiles ?? {}).some((x) => x.state === 'running') ? LOG_POLL_MS : false),
})
export function useTestLogModel() {
  const done = useInvalidateAi()
  return useMutation({ mutationFn: (profile: string) => api.post<LogModelTest>(`/ai/logs/test/${encodeURIComponent(profile)}`), onSettled: done })
}
/** Closes the notice that the AI now reads log lines; turnOff also switches that off. */
export function useCloseLogsNotice() {
  const done = useInvalidateAi()
  return useMutation({ mutationFn: (turnOff: boolean) => api.post<AiConfigView>('/ai/logs/notice', { turn_off: turnOff }), onSuccess: done })
}

// S-AI-8: activity log (read only: entries cannot be edited or deleted)
export interface ActivityFilter { job?: string; result?: ActivityResult | ''; from?: string; to?: string }
export function useActivity(f: ActivityFilter) {
  const q = new URLSearchParams()
  if (f.job) q.set('job', f.job)
  if (f.result) q.set('result', f.result)
  if (f.from) q.set('from', new Date(`${f.from}T00:00:00`).toISOString())
  if (f.to) q.set('to', new Date(`${f.to}T23:59:59.999`).toISOString())
  return useQuery({ queryKey: ['ai', 'activity', q.toString()], queryFn: () => api.get<ActivityList>(`/ai/activity?${q}`) })
}
export const useVerifyChain = () => useQuery({ queryKey: ['ai', 'activity-verify'], queryFn: () => api.get<ActivityVerify>('/ai/activity/verify') })
export const useAskConnections = (enabled = true) => useQuery({ queryKey: ['ai', 'ask-connections'], queryFn: () => api.get<AskConnectionsView>('/ai/ask/connections'), enabled })
export function useSetAskConnection() {
  const done = useInvalidateAi()
  return useMutation({ mutationFn: (b: { id: string; allowed: boolean }) => api.put<AskConnection>(`/ai/ask/connections/${encodeURIComponent(b.id)}`, { allowed: b.allowed }), onSuccess: done })
}
export const useActivitySettings = () => useQuery({ queryKey: ['ai', 'activity-settings'], queryFn: () => api.get<ActivitySettings>('/ai/activity/settings') })
export function useSaveActivitySettings() {
  const done = useInvalidateAi()
  return useMutation({ mutationFn: (b: ActivitySettings) => api.put<ActivitySettings>('/ai/activity/settings', b), onSuccess: done })
}
