// Inventory INV-41 (6), findings INV-6c: marking a row a scan, SNMP or an agent reported as not installed closes the open findings only
// that row produced, in the same request, and the box answers what came of it (outcome). The dialog says that, and why any finding
// on the row's CVEs stayed open (a scan confirmed it, a person reopened it or accepted its risk after the mark, or another source
// still reports the software).
import type { TFunction } from 'i18next'
import { useDeviceAction } from '@/features/inventory/api'
import { api } from '@/lib/api'
import type { Outcome } from '@/lib/outcome'
import type { FindingRow } from './types'

/** What marking did: the box's answer (`outcome`: what closed), and why findings on the row's CVEs stay open, by reason (a failed read
 *  of the device's findings afterwards only leaves those reasons unsaid). */
export type NotInstalledOutcome = { outcome?: Outcome; scanned: number; reopened: number; accepted: number; other: number }

/** The sentence findings writes on a finding a person kept open on a row they said is not installed (findings INV-6c). */
const KEPT = 'This finding stays open because a person reopened it or accepted its risk'

/** Why a finding stayed open: a person's newest reopen or acceptance when findings says a person kept it, else another source. */
export function keptBy(f: Pick<FindingRow, 'history'>): 'reopened' | 'accepted' | 'other' {
  if (!f.history.some((h) => h.note?.includes(KEPT))) return 'other'
  const last = f.history.filter((h) => h.user !== 'system' && (h.action === 'reopened' || h.action === 'risk_accepted')).at(-1)
  return last?.action === 'risk_accepted' ? 'accepted' : 'reopened'
}

const OPEN = new Set(['confirmed', 'suspected'])
const deviceFindings = (assetId: string) => api.get<{ items: FindingRow[] }>(`/findings?asset=${encodeURIComponent(assetId)}`).then((r) => r.items)

/** Marks the row (the box closes its findings in the request and says so), then reads why any finding on its CVEs stays open. */
export function useNotInstalled(assetId: string) {
  const act = useDeviceAction(assetId)
  const mark = async (sw: { id: string; kev_cves?: string[] }): Promise<NotInstalledOutcome> => {
    const cves = new Set(sw.kev_cves ?? [])
    const res = await act.notInstalled.mutateAsync(sw.id)
    const out: NotInstalledOutcome = { outcome: res?.outcome, scanned: 0, reopened: 0, accepted: 0, other: 0 }
    const read = await deviceFindings(assetId).catch(() => null)
    for (const f of read ?? []) {
      if (!OPEN.has(f.status) || !cves.has(f.cve)) continue
      if (f.basis === 'scan') out.scanned++
      else out[keptBy(f)]++
    }
    return out
  }
  return { mark, isPending: act.notInstalled.isPending, request: act.notInstalled } // request: what a dialog's footer reads for a refusal
}

/** Why findings stayed open: "1 stays open: a scan confirmed it." (empty when none did). */
export function keptText(t: TFunction, o: NotInstalledOutcome) {
  return [
    o.scanned ? t('findings:notInstalled.keptScan', { count: o.scanned }) : '',
    o.reopened ? t('findings:notInstalled.keptReopened', { count: o.reopened }) : '',
    o.accepted ? t('findings:notInstalled.keptAccepted', { count: o.accepted }) : '',
    o.other ? t('findings:notInstalled.keptOther', { count: o.other }) : '',
  ].filter(Boolean).join(' ')
}
