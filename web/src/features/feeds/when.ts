// When something was reported, as Home and the CVE page say it: relative while it is recent ("yesterday", "5 days ago"), a date once
// it is older than about two weeks ("11 Feb 2026"). Days are the organization's (a calendar day stays as it is).
import { dayOf, fmtDate } from '@/lib/format'

const RECENT_DAYS = 14
const rtf = new Intl.RelativeTimeFormat('en-GB', { numeric: 'auto' })
const utc = (day: string) => { const [y, m, d] = day.split('-').map(Number) as [number, number, number]; return Date.UTC(y, m - 1, d) }

/** Days from `iso` to today, both read as the organization's calendar days. */
export function daysAgo(iso: string, now = new Date()): number {
  return Math.round((utc(dayOf(now.toISOString())) - utc(dayOf(iso))) / 86_400_000)
}

/** `{ recent, text }`: "yesterday" (recent) or "11 Feb 2026". A day in the future is written as a date. */
export function whenOf(iso: string, now = new Date()): { recent: boolean; text: string } {
  const days = daysAgo(iso, now)
  if (days >= 0 && days < RECENT_DAYS) return { recent: true, text: rtf.format(-days, 'day') }
  return { recent: false, text: fmtDate(iso) }
}

