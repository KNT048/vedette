import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import type { Alert, Severity as AlertSeverity, AlertSort, AlertsResponse, AlertWindow, Overview } from './types'

export const useOverview = () => useQuery({ queryKey: ['detection', 'overview'], queryFn: () => api.get<Overview>('/detection/overview'), refetchInterval: 60_000, refetchIntervalInBackground: false })

export type AlertQuery = { window: AlertWindow; q: string; sort: AlertSort; severity: AlertSeverity | ''; offset: number; limit: number }
const alertsUrl = (p: AlertQuery) =>
  `/detection/alerts?window=${p.window}&q=${encodeURIComponent(p.q)}&sort=${p.sort}${p.severity ? `&severity=${p.severity}` : ''}&offset=${p.offset}&limit=${p.limit}`
export const alertsKey = (p: AlertQuery) => ['detection', 'alerts', p]
// The list reads itself again (useLiveRead), which holds off while the person works on the rows: no reconnect refetch.
export const useAlerts = (p: AlertQuery, enabled: boolean) =>
  useQuery({ queryKey: alertsKey(p), queryFn: () => api.get<AlertsResponse>(alertsUrl(p)), enabled, placeholderData: keepPreviousData, retry: false, refetchOnReconnect: false })

export const useAlert = (id: string) =>
  useQuery({ queryKey: ['detection', 'alert', id], queryFn: () => api.get<Alert>(`/detection/alerts/${encodeURIComponent(id)}`), retry: false, enabled: !!id })
