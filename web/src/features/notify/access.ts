// What the pages of an access incident decide, apart from how they draw it.
import type { useTranslation } from 'react-i18next'
import { fmtDateTime } from '@/lib/format'
import type { Incident, IncidentDetail, IncidentStep } from './types'

type T = ReturnType<typeof useTranslation>['t']

/** The story of an incident of kind access, from the link to its steps in the logs; "" when it names none. */
export const storyOf = (i: Incident) => new URLSearchParams(i.link.split('?')[1]).get('story') ?? ''

/** An open question: nobody said yes or no ("not sure" leaves it open). */
export const asks = (i: Incident) => i.status !== 'resolved' && !!i.question && i.question.answer !== 'yes' && i.question.answer !== 'no'

/** A step that matters by itself; the others only say how it came about. */
export const serious = (s: IncidentStep) => s.level === 'critical' || s.level === 'high' || s.level === 'medium'

/** Past this many steps the list shows the serious ones first, and past MAIN of those, the first and last of them. */
const ALL_UP_TO = 15
const MAIN = 20

/** The steps shown before "Show all": `gap` is where steps between the first and last were cut. */
export function mainSteps(steps: IncidentStep[]): { shown: IncidentStep[]; gap: number | null; hidden: number } {
  if (steps.length <= ALL_UP_TO) return { shown: steps, gap: null, hidden: 0 }
  const main = steps.filter(serious)
  const pool = main.length ? main : steps
  if (pool.length <= MAIN) return { shown: pool, gap: null, hidden: steps.length - pool.length }
  return { shown: [...pool.slice(0, MAIN / 2), ...pool.slice(-MAIN / 2)], gap: MAIN / 2, hidden: steps.length - MAIN }
}

/** What happened since a person saw the steps: new ones, and those that took more lines. */
export const newSince = (seen: ReadonlyMap<string, number>, steps: IncidentStep[]) => steps.filter((s) => seen.get(s.key) !== s.count)

const IT_STEPS = 10

/** The text a person who is not sure sends to their IT provider. */
export function providerText(t: T, d: IncidentDetail, link: string) {
  const a = d.incident
  const source = [...new Set(d.steps.map((s) => s.source).filter(Boolean))].join(', ')
  const steps = (d.steps.some(serious) ? d.steps.filter(serious) : d.steps).slice(-IT_STEPS)
  return [
    t('access.it.intro'), '', a.title,
    ...(a.account ? [t('access.it.account', { account: a.account })] : []),
    ...(a.address ? [t('access.it.from', { address: a.address })] : []),
    ...(source ? [t('access.it.seenBy', { source })] : []),
    ...(steps.length ? ['', t('access.it.steps'), ...steps.map((s) => `- ${fmtDateTime(s.at)}: ${s.text}${s.detail ? ` [${s.detail}]` : ''}`)] : []),
    '', t('access.it.ask'), t('access.it.link', { link }),
  ].join('\n')
}
