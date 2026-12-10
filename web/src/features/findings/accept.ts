// Days of "Accept risk until…" (S-MIT-1), on the person's own calendar.
import { MAX_ACCEPT_DAYS, MITIGATION_REVIEW_DAYS } from './contract'

/** 'YYYY-MM-DD' of the day `days` after `from`, on the person's own calendar. */
export function dayAfter(from: Date, days: number): string {
  const d = new Date(from.getFullYear(), from.getMonth(), from.getDate() + days)
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`
}

/** CISA's deadline is a day before today, on the person's own calendar (M2-6: "passed on", not "requires action by"). */
export const overdue = (due: string, today = new Date()) => due < dayAfter(today, 0)

/** The first and the last day a risk can be accepted until: tomorrow and a year from today. */
export const untilBounds = (today = new Date()) => ({ min: dayAfter(today, 1), max: dayAfter(today, MAX_ACCEPT_DAYS) })

/** Whether `until` is a day the box takes (the dialog checks before sending; the API says bad_until otherwise). */
export function untilOk(until: string, today = new Date()) {
  const { min, max } = untilBounds(today)
  return /^\d{4}-\d{2}-\d{2}$/.test(until) && until >= min && until <= max
}

/** A mitigation's review day when the person picks none: MITIGATION_REVIEW_DAYS ahead on their own calendar. */
export const defaultReview = () => dayAfter(new Date(), MITIGATION_REVIEW_DAYS)

/** What Vedette watches after a mitigation, from the ports the answer names: "Vedette will tell you if port 22 answers again." */
export function watchWords(t: (k: string, o?: Record<string, unknown>) => string, ports: readonly number[] | undefined): string {
  if (!ports) return ''
  if (!ports.length) return t('mitigate.watchAny')
  return t('mitigate.watch', { ports: new Intl.ListFormat('en', { type: 'disjunction' }).format(ports.map(String)) })
}
