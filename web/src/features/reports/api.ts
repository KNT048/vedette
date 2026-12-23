import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '@/lib/api'
import type { AiSummary, PdplOrg, PdplReport, PdplState, ReportDefinition, ReportDefinitionInput, ReportDocument, ReportDraft, SentReport, SentReportItem } from './types'

// The periodic security report: its one definition, the document of the current period, sending and the sent documents.
// `enabled`: false while the module is off (its routes are 404) or the part that reads it is not on screen.
export const useDefinition = (enabled = true) => useQuery({ queryKey: ['reports', 'definition'], queryFn: () => api.get<ReportDefinition>('/reports/definition'), enabled })
export const useReportDocument = (enabled = true) => useQuery({ queryKey: ['reports', 'document'], queryFn: () => api.get<ReportDocument>('/reports/document'), enabled })
export const useDraft = (enabled = true) => useQuery({ queryKey: ['reports', 'draft'], queryFn: () => api.get<ReportDraft>('/reports/draft'), enabled })
export const useSentList = () => useQuery({ queryKey: ['reports', 'history'], queryFn: () => api.get<{ items: SentReportItem[] }>('/reports/history') })
export const useSentReport = (id: string) => useQuery({ queryKey: ['reports', 'history', id], queryFn: () => api.get<SentReport>(`/reports/history/${encodeURIComponent(id)}`), enabled: id !== '' })
export const usePdpl = () => useQuery({ queryKey: ['reports', 'pdpl'], queryFn: () => api.get<PdplState>('/reports/pdpl') })

function useRefresh() {
  const qc = useQueryClient()
  return () => { void qc.invalidateQueries({ queryKey: ['reports'] }); void qc.invalidateQueries({ queryKey: ['ai'] }) }
}
export function useSaveDefinition() {
  const done = useRefresh()
  return useMutation({ mutationFn: (b: ReportDefinitionInput) => api.put<ReportDefinition>('/reports/definition', b), onSuccess: done })
}
export function useSaveDraft() {
  const done = useRefresh()
  return useMutation({ mutationFn: (b: ReportDraft) => api.put<ReportDraft>('/reports/draft', b), onSuccess: done })
}
export function useSendReport() {
  const done = useRefresh()
  return useMutation({ mutationFn: () => api.post<SentReportItem>('/reports/send'), onSuccess: done })
}
export function useSaveOrg() {
  const done = useRefresh()
  return useMutation({ mutationFn: (b: PdplOrg) => api.put<PdplOrg>('/reports/pdpl/org', b), onSuccess: done })
}
export function useGeneratePdpl() {
  const done = useRefresh()
  return useMutation({ mutationFn: () => api.post<PdplReport>('/reports/pdpl/generate'), onSuccess: done })
}
export function usePdplAi() {
  const done = useRefresh()
  return useMutation({ mutationFn: () => api.post<AiSummary>('/reports/pdpl/ai-summary'), onSuccess: done })
}
