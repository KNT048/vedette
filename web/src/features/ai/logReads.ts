// What the pages of the AI on the logs decide, apart from how they draw it: when a time was, which models read lines, whether a
// person can start a look or a check.
import { fmtDate, fmtDateTime, fmtTime } from '@/lib/format'
import type { AiJob, AiProfile, Assignments, LogStopped } from './types'

/** The time of today, the date and time of another day. */
export const when = (iso: string) => (fmtDate(iso) === fmtDate(new Date().toISOString()) ? fmtTime(iso) : fmtDateTime(iso))

/** The watch and the check: the two jobs that read log lines by themselves. */
export const LOG_JOBS = ['log-digest', 'log-investigate'] as const satisfies readonly AiJob[]

/** The profiles that read log lines: the first choice of the two jobs, those asked only when it does not answer, and those of the
 *  questions, which are sent the lines a question needs, unless the first choice already names them. */
export function logReaders(profiles: AiProfile[], assign: Assignments) {
  const of = (slot: 'primary' | 'fallback') => [...new Set(LOG_JOBS.map((j) => assign.jobs[j]?.[slot]))].flatMap((id) => profiles.find((p) => p.id === id) ?? [])
  const primary = of('primary')
  const ask = [...new Set([assign.jobs['ask-my-data']?.primary, assign.jobs['ask-my-data']?.fallback])].flatMap((id) => profiles.find((p) => p.id === id) ?? [])
  return { primary, fallback: of('fallback').filter((p) => !primary.includes(p)), ask: ask.filter((p) => !primary.includes(p)) }
}

/** A person may start a look or a check in these states; in the others nothing would answer. */
export const canStart = (stopped: LogStopped | null) => !stopped || stopped.code === 'budget' || stopped.code === 'model_failing'
