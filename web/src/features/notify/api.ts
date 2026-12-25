import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import type { z } from 'zod'
import { api } from '@/lib/api'
import { errorText } from '@/lib/errorText'
import { MAX_SEEN } from './contract'
import type { LinesResponse as Lines } from '@/features/logs/contract'
import type { AlertTrigger, AlertTriggerView, VulnerabilityTriggerView, EmailSignin, EmailSigninStart, FindingNotices, HistoryItem, HistoryResponse, IncidentDetail, IncidentsResponse, IncidentStatus, Channel, ChannelInput, ChannelsResponse, ChannelType, Quiet, TestResult, LinkApprover, LinkApprovers, ZaloContacts, ZaloFound, ZaloLogin, TelegramChat, UnsentNotice, AnswerValue } from './types'

type LinesResponse = z.infer<typeof Lines>

export const INCIDENTS_KEY = ['notify', 'incidents']
// The page reads it again by itself (useLiveRead), which holds off while the person works on the rows: no reconnect refetch.
export const useIncidents = () => useQuery({ queryKey: INCIDENTS_KEY, queryFn: () => api.get<IncidentsResponse>('/notify/incidents'), refetchOnReconnect: false })
export const useIncident = (id: string) => useQuery({ queryKey: ['notify', 'incident', id], queryFn: () => api.get<IncidentDetail>(`/notify/incidents/${encodeURIComponent(id)}`), retry: false })
export const useHistory = () => useQuery({ queryKey: ['notify', 'history'], queryFn: () => api.get<HistoryResponse>('/notify/history') })
export const useFindingNotices = (id: string) => useQuery({ queryKey: ['notify', 'finding', id], queryFn: () => api.get<FindingNotices>(`/notify/findings/${encodeURIComponent(id)}/notices`) })
export const useLegacyTarget = (id: string) => useQuery({ queryKey: ['notify', 'legacy', id], queryFn: () => api.get<{ to: string }>(`/notify/alerts/${encodeURIComponent(id)}/target`), retry: false })
// Zalo OA and Zalo personal are hidden for now: the code stays, only the list leaves them out.
const HIDDEN_CHANNELS: string[] = ['zalo', 'zalo-personal']
const hideZalo = (r: ChannelsResponse): ChannelsResponse => ({ ...r, channels: r.channels.filter((c) => !HIDDEN_CHANNELS.includes(c.type)) })
export const useChannels = (opts: { retry?: boolean; enabled?: boolean } = {}) => useQuery({ queryKey: ['notify', 'channels'], queryFn: () => api.get<ChannelsResponse>('/notify/channels'), select: hideZalo, ...opts })

function useInvalidating<V, R>(fn: (v: V) => Promise<R>) {
  const qc = useQueryClient()
  // The nav badge and Home count open incidents from GET /findings/overview: read it again too, or the badge keeps the old count
  return useMutation({ mutationFn: fn, onSuccess: () => { void qc.invalidateQueries({ queryKey: ['notify'] }); void qc.invalidateQueries({ queryKey: ['findings', 'model', 'overview'] }) } })
}

/** Acknowledge or resolve many incidents with one note (INV-25). */
export const useBulkIncidents = () => useInvalidating((v: { ids: string[]; status: 'acknowledged' | 'resolved'; note?: string }) =>
  api.post<{ updated: number; already_resolved: number; already_acknowledged: number }>('/notify/incidents/status', v))
export const useSetStatus = () => useInvalidating(({ id, status, note }: { id: string; status: IncidentStatus; note?: string }) => api.patch<IncidentDetail>(`/notify/incidents/${encodeURIComponent(id)}`, { status, note }))
/** The answer to the question of an access incident. A state the person has not seen (409 changed) is read again before they answer. */
export function useAnswerIncident(id: string) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (v: { answer: AnswerValue; remember?: 'address' | 'account'; seen_rev: number }) => api.post<IncidentDetail>(`/notify/incidents/${encodeURIComponent(id)}/answer`, v),
    onSuccess: (d) => {
      qc.setQueryData(['notify', 'incident', id], d)
      void qc.invalidateQueries({ queryKey: INCIDENTS_KEY })
      void qc.invalidateQueries({ queryKey: ['findings', 'model', 'overview'] })
    },
    onError: () => void qc.invalidateQueries({ queryKey: ['notify', 'incident', id] }),
  })
}
/** The stored log line behind a step; read only when the person opens it. */
export const useLogLine = (ref: string, enabled: boolean) => useQuery({ queryKey: ['logs', 'lines', ref], queryFn: () => api.get<LinesResponse>(`/logs/lines?refs=${encodeURIComponent(ref)}`), enabled, retry: false })
export const useResend = () => useInvalidating((id: string) => api.post<HistoryItem>(`/notify/history/${encodeURIComponent(id)}/resend`))
/** Marks messages that did not arrive as seen, or takes the mark back; Home and the top bar count them again from the box. */
export function useMarkSeen() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (v: { ids: string[]; seen: boolean } | { until: string; seen: true }) => api.post<{ ids: string[] }>('/notify/history/seen', v),
    onSettled: () => { for (const k of [['notify'], ['findings', 'model', 'overview']]) void qc.invalidateQueries({ queryKey: k }) },
  })
}
/** The mark with its toast, which offers the way back. */
export function useSeenAction() {
  const { t } = useTranslation('notify')
  const mark = useMarkSeen()
  const run = (v: { ids: string[] } | { until: string }) => mark.mutate({ ...v, seen: true }, {
    onSuccess: ({ ids }) => {
      if (!ids.length) return
      toast.success(t('history.seen.done', { count: ids.length }), ids.length > MAX_SEEN ? undefined : { action: { label: t('history.seen.undo'), onClick: () => mark.mutate({ ids, seen: false }, { onError: (e) => toast.error(errorText(e)) }) } })
    },
    onError: (e) => toast.error(errorText(e)),
  })
  return { mark, run }
}
export const useSendNow = () => useInvalidating((id: string) => api.post<UnsentNotice>(`/notify/notices/${encodeURIComponent(id)}/send`))
export const useSaveChannel = () => useInvalidating(({ type, ...v }: ChannelInput & { type: ChannelType }) => api.put<Channel>(`/notify/channels/${type}`, v))
export const useRemoveChannel = () => useInvalidating((type: ChannelType) => api.del<void>(`/notify/channels/${type}`))
export const useTestChannel = () => useInvalidating((type: ChannelType) => api.post<TestResult>(`/notify/channels/${type}/test`))
// A user sign-in of the email channel; nothing is cached (each answer is the state of that sign-in)
export const useStartEmailSignin = () => useMutation({ mutationFn: (v: EmailSigninStart) => api.post<EmailSignin>('/notify/email-signin', v) })
export const useCheckEmailSignin = () => useMutation({ mutationFn: ({ id, url }: { id: string; url?: string }) => api.post<EmailSignin>(`/notify/email-signin/${encodeURIComponent(id)}`, url === undefined ? {} : { url }) })
export const useSaveRules = () => useInvalidating((v: { quiet: Quiet }) => api.put<{ quiet: Quiet }>('/notify/rules', v))
export const useSaveTriggers = () => useInvalidating((v: { triggers: AlertTrigger[]; vulnerability_trigger: { on: boolean } }) => api.put<{ triggers: AlertTriggerView[]; vulnerability_trigger: VulnerabilityTriggerView }>('/notify/triggers', v))


// Zalo personal set-up. The QR sign-in is polled every 2 s while it waits for the phone; the approvers' link state every 3 s
// while a code is on its way or waits for a reply.
const LIVE: ZaloLogin['state'][] = ['waiting', 'scanned']
export const useZaloLogin = (enabled: boolean) => useQuery({ queryKey: ['notify', 'zalo', 'login'], queryFn: () => api.get<ZaloLogin>('/notify/zalo/login'), enabled,
  refetchInterval: (q) => (q.state.data && LIVE.includes(q.state.data.state) ? 2000 : false) })
export function useStartZaloLogin() {
  const qc = useQueryClient()
  return useMutation({ mutationFn: () => api.post<ZaloLogin>('/notify/zalo/login'), onSuccess: (v) => { qc.setQueryData(['notify', 'zalo', 'login'], v) } })
}
export const cancelZaloLogin = () => api.del<void>('/notify/zalo/login')
export const useZaloContacts = (enabled: boolean) => useQuery({ queryKey: ['zalo-contacts'] /* not under 'notify': a save must not ask Zalo again */, queryFn: () => api.get<ZaloContacts>('/notify/zalo/contacts'), enabled, retry: false, staleTime: Infinity })
export const useResolveZalo = () => useMutation({ mutationFn: (query: string) => api.post<ZaloFound>('/notify/zalo/resolve', { query }) })
const WAITING: LinkApprover['state'][] = ['sending', 'waiting']
/** A channel whose approvers confirm a link sent to their chat account (Zalo personal, Telegram). */
export type LinkKind = 'zalo' | 'telegram'
export const useLinkApprovers = (kind: LinkKind, enabled: boolean) => useQuery({ queryKey: ['notify', kind, 'approvers'], queryFn: () => api.get<LinkApprovers>(`/notify/${kind}/approvers`), enabled,
  refetchInterval: (q) => (q.state.data?.items.some((a) => WAITING.includes(a.state)) ? 3000 : false) })
export const useSendLink = (kind: LinkKind) => useInvalidating((userId: string) => api.post<LinkApprover>(`/notify/${kind}/approvers/${encodeURIComponent(userId)}/code`))
// Find my chat. The token goes in the body (empty = the saved one, which never leaves the box); nothing is cached.
export const useFindTelegramChats = () => useMutation({ mutationFn: (token: string) => api.post<{ items: TelegramChat[]; fresh: boolean }>('/notify/telegram/chats', { token }) })
