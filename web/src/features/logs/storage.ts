// S-LOG-1: the arithmetic of the storage limit, from the fields of GET /logs/sources (StorageLimit.tsx draws it).
import type { SourcesResponse } from './types'

const DAY = 86_400_000
export const GB = 1e9
/** The choices of the dialog, in GB; Custom and No limit come after them. */
export const PRESETS = [2, 4, 8, 16, 32] as const

/** The storage fields of GET /logs/sources; each may be missing from an older box or a test. */
export type Storage = Pick<SourcesResponse, 'retention_days'> & Partial<Pick<SourcesResponse, 'max_bytes' | 'logs_used_bytes' | 'logs_bytes' | 'disk_free_bytes' | 'disk_floor_bytes' | 'oldest_line_at' | 'space_cut' | 'paused'>>

/** Bytes in decimal gigabytes, as the page prints sizes: "4 GB", "12.5 GB", "0.4 GB". */
export function gbText(n: number) {
  const v = n / GB
  return `${v >= 10 ? Math.round(v) : Math.round(v * 10) / 10} GB`
}

export type Kept =
  | { kind: 'none' }
  | { kind: 'kept'; days: number; since: string; why: 'limit' | 'disk' | 'retention' | 'started' }

/** How much younger than the retention the oldest line may be and still be "the retention period": the cleanup runs every hour, so
 *  right after it the oldest line is about as old as the retention; an hour more for a source that sends a line now and then. */
const RETENTION_SLACK = 2 * 3_600_000

/** What the logs keep now and why, measured: days = now - the oldest line. The oldest line about as old as the retention
 *  (RETENTION_SLACK): the retention is the reason. Younger: a space cut inside the retention window when there was one, otherwise the
 *  logs simply started then. */
export function keptNow(s: Storage, now = Date.now()): Kept {
  if (!s.oldest_line_at) return { kind: 'none' }
  const since = s.oldest_line_at
  const days = Math.max(0, (now - Date.parse(since)) / DAY)
  if (days * DAY >= s.retention_days * DAY - RETENTION_SLACK) return { kind: 'kept', days, since, why: 'retention' }
  const cut = s.space_cut
  if (cut && Date.parse(cut.at) >= now - s.retention_days * DAY) return { kind: 'kept', days, since, why: cut.by }
  return { kind: 'kept', days, since, why: 'started' }
}

/** Bytes a day at the current rate (what the logs use over the time they cover), or null when they cover less than an hour. */
export function ratePerDay(s: Storage, now = Date.now()): number | null {
  if (!s.oldest_line_at || s.logs_used_bytes == null) return null
  const span = now - Date.parse(s.oldest_line_at)
  if (span < 3_600_000 || s.logs_used_bytes <= 0) return null
  return (s.logs_used_bytes / span) * DAY
}

/** What the disk lets the logs take before its floor: the space they use plus the free space, less the floor; null when not known. */
export function diskRoom(s: Storage): number | null {
  if (s.disk_free_bytes == null || s.disk_floor_bytes == null) return null
  return (s.logs_bytes ?? s.logs_used_bytes ?? 0) + s.disk_free_bytes - s.disk_floor_bytes
}

export type Estimate = { days: number; full: boolean; disk: boolean } | null

/** About how many days a limit of `bytes` (null: no limit) keeps at the current rate: capped at the retention (full) and by the disk room
 *  (disk: the free space allows less than the limit). Null when there is no rate yet. */
export function estimate(s: Storage, bytes: number | null, now = Date.now()): Estimate {
  const rate = ratePerDay(s, now)
  if (rate === null) return null
  const room = diskRoom(s)
  const disk = room !== null && (bytes === null || room < bytes)
  const cap = disk ? Math.max(0, room!) : bytes
  if (cap === null) return { days: s.retention_days, full: true, disk: false }
  const days = cap / rate
  return days >= s.retention_days ? { days: s.retention_days, full: true, disk: false } : { days, full: false, disk }
}

/** About how many bytes of the oldest logs a new limit deletes now (the purge goes down to 90% of it); 0 when none. */
export function toDelete(s: Storage, bytes: number | null) {
  if (bytes === null || s.logs_used_bytes == null || bytes >= s.logs_used_bytes) return 0
  return s.logs_used_bytes - bytes * 0.9
}
