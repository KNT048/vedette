// The one read Home adds to the overview: how many findings were closed this week (Handled). Its key sits under ['findings'], so a
// change to any finding reads it again (findings/api.ts useModelWrite).
import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import type { HandledList } from '@/features/findings/types'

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
