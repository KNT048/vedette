// "I updated <software>" (S-MIT-1): save the new version through inventory; its answer says what the match closed.
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '@/lib/api'
import type { DeviceDetail, SoftwareLine } from '@/features/inventory/types'
import { follow, type WithOutcome } from '@/lib/outcomeFollow'

/** The device's software, read from inventory's device API (its own key under 'findings', so a findings change refreshes it). */
export const useDeviceSoftware = (assetId: string | undefined) =>
  useQuery({
    queryKey: ['findings', 'software', assetId ?? ''],
    queryFn: () => api.get<DeviceDetail>(`/inventory/devices/${encodeURIComponent(assetId ?? '')}`),
    enabled: !!assetId, retry: false,
  })

/** The software a CVE was matched to: the rows whose KEV keys give it. Empty when none does (an alias or CPE match). */
export const softwareFor = (sw: SoftwareLine[] | undefined, cve: string) => (sw ?? []).filter((s) => s.kev_cves.includes(cve))

/** PATCH the version (inventory INV-26 (3)): the box matches the device in the request and answers what came of it (`outcome`). */
export function useSetVersion(assetId: string) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ sid, version, confirm }: { sid: string; version: string; confirm?: boolean }) =>
      api.patch<WithOutcome<{ ok: true; changed?: boolean }>>(`/inventory/devices/${encodeURIComponent(assetId)}/software/${encodeURIComponent(sid)}`,
        { version, ...(confirm ? { confirm: true } : {}) }).then(follow),
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: ['findings'] })
      void qc.invalidateQueries({ queryKey: ['inventory'] })
    },
  })
}
