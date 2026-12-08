// The reads Home adds to the overview: the severity of every open finding (the By fix list summed), the exploited findings with
// their evidence (By device filtered to the exploited layers) and how many findings were closed this week (Handled). Their keys sit
// under ['findings'], so a change to any finding reads them again (findings/api.ts useModelWrite).
import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import type { DeviceCards, FixCards, HandledList, SeverityCounts } from '@/features/findings/types'

const PAGE = 100 // the most one request of a list may ask for (findings contract PAGE_MAX)
const MAX_PAGES = 20

/** Every page of a list, one request after the other, until the total is reached. */
async function pages<T extends { items: unknown[]; total: number }>(path: (offset: number) => string): Promise<T> {
  const first = await api.get<T>(path(0))
  const items = [...first.items]
  for (let p = 1; items.length < first.total && p < MAX_PAGES; p++) {
    const next = await api.get<T>(path(p * PAGE))
    if (!next.items.length) break
    items.push(...next.items)
  }
  return { ...first, items }
}

const ZERO: SeverityCounts = { critical: 0, high: 0, medium: 0, low: 0, none: 0, unscored: 0 }

/** The open findings by severity band, and the fixes that clear them (how many, how many for an exploited flaw). */
export function useHomeSeverity(enabled: boolean) {
  return useQuery({
    queryKey: ['findings', 'home', 'severity'], enabled, retry: false, staleTime: 60_000,
    queryFn: async () => {
      const f = await pages<FixCards>((o) => `/findings/fixes?offset=${o}&limit=${PAGE}`)
      const severity = f.items.reduce((a, c) => ({
        critical: a.critical + c.severity.critical, high: a.high + c.severity.high, medium: a.medium + c.severity.medium,
        low: a.low + c.severity.low, none: a.none + c.severity.none, unscored: a.unscored + c.severity.unscored,
      }), ZERO)
      const exploited = f.items.filter((c) => c.status === 'under_attack' || c.status === 'exploited').length
      return { severity, fixes: f.total, exploited }
    },
  })
}

/** The open findings that are exploited (in the wild or here), each with its device and evidence. */
export function useHomeSignals(enabled: boolean) {
  return useQuery({
    queryKey: ['findings', 'home', 'signals'], enabled, retry: false, staleTime: 60_000,
    queryFn: async () => {
      const d = await pages<DeviceCards>((o) => `/findings/devices?status=under_attack,exploited&offset=${o}&limit=${PAGE}`)
      return d.items.flatMap((card) => card.blocks.flatMap((block) => block.findings
        .filter((f) => f.status === 'under_attack' || f.status === 'exploited')
        .map((finding) => ({ device: card.device, finding }))))
    },
  })
}

/** Findings closed (handled by a person or proven fixed) in the last 7 days; Vedette's corrections of its own match left out. */
export function useClosedThisWeek(enabled: boolean) {
  return useQuery({
    queryKey: ['findings', 'home', 'closed'], enabled, retry: false, staleTime: 60_000,
    queryFn: async () => {
      const from = new Date(Date.now() - 7 * 86_400_000).toISOString()
      return (await api.get<HandledList>(`/findings/handled?from=${encodeURIComponent(from)}&offset=0&limit=1`)).total
    },
  })
}
