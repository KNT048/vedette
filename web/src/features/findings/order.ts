// The one order of a list's CVE rows, the server's (rowOrder in the findings module) and the page's where it puts several blocks' rows
// together (a By fix card over several devices): evidence first, age second.
import { OPEN_FINDING_STATUSES } from '@/lib/statusCodes'

/** What a row's place in the order reads (CveRow). */
export type OrderedRow = { cve: string; status: string; epss: number | null; published: string | null; severity: { score: number } | null }

const layer = (s: string) => { const i = (OPEN_FINDING_STATUSES as readonly string[]).indexOf(s); return i < 0 ? 9 : i }

/** The most urgent status first; then EPSS, the highest first (none last); then the newer CVE first (no day last); then the most
 *  severe (no score last); then the CVE. */
export function rowOrder(a: OrderedRow, b: OrderedRow): number {
  return layer(a.status) - layer(b.status)
    || (a.epss === null ? 1 : 0) - (b.epss === null ? 1 : 0) || (b.epss ?? 0) - (a.epss ?? 0)
    || (a.published === null ? 1 : 0) - (b.published === null ? 1 : 0) || (b.published ?? '').localeCompare(a.published ?? '')
    || (b.severity?.score ?? -1) - (a.severity?.score ?? -1)
    || a.cve.localeCompare(b.cve)
}
