// S-LOG-1: sizes and the arithmetic of what a source keeps (SourceStorageDialog.tsx draws it).
import type { SourceStorage } from './types'

export const GB = 1e9

/** Bytes in decimal gigabytes, as the page prints sizes: "4 GB", "12.5 GB", "0.4 GB"; under 0.1 GB "under 0.1 GB". */
export function gbText(n: number) {
  const v = n / GB
  return `${v >= 10 ? Math.round(v) : Math.round(v * 10) / 10} GB`
}

/** What a person typed for a limit in GB (whole or with decimals, a comma too): null when empty (no limit), undefined when it is not a
 *  size from min to max GB. */
export function parseGB(text: string, min: number, max: number): number | null | undefined {
  const s = text.trim().replace(',', '.')
  if (s === '') return null
  if (!/^\d+(\.\d+)?$/.test(s)) return undefined
  const v = Number(s)
  return v >= min && v <= max ? Math.round(v * GB) : undefined
}
export const gbInput = (bytes: number | null) => (bytes === null ? '' : String(Math.round((bytes / GB) * 1000) / 1000))

/** Saving `next` deletes stored lines now that today's rules keep: a shorter time than the oldest line's age, or a limit under what is kept. */
export function deletesNow(kept: { keep_hours: number; max_bytes: number | null; kept_bytes: number; oldest_line_at: string | null }, next: Pick<SourceStorage, 'keep_hours' | 'max_bytes'>, now = Date.now()) {
  const old = next.keep_hours < kept.keep_hours && !!kept.oldest_line_at && now - Date.parse(kept.oldest_line_at) > next.keep_hours * 3_600_000
  return old || (next.max_bytes !== null && next.max_bytes !== kept.max_bytes && kept.kept_bytes > next.max_bytes)
}
