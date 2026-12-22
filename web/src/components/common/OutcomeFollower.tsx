// Reads the result of every change whose match was still running when the box answered (web/src/lib/outcomeFollow.ts), on whatever page
// the person is (the shell draws it once): when the result is in, the findings and devices on screen are read again, and it is said in a
// toast unless the person is on the device's own page, whose "Your last change" says it (LastChange). It draws nothing itself.
import { useEffect } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { useLocation } from 'react-router'
import { fmtWhen } from '@/lib/format'
import { endFollow, followFor, isFinalError, useAllFollowed, useLaterOutcome, type Followed } from '@/lib/outcomeFollow'
import { useMe } from '@/lib/session'
import { useOutcomeWords } from './ActionResult'

/** How many results are read at a time (a change of many devices is read a few devices after the other). */
const AT_ONCE = 4

export function OutcomeFollower() {
  const user = useMe().data?.id
  return user ? <Changes key={user} user={user} /> : null
}

function Changes({ user }: { user: string }) {
  const all = useAllFollowed(user)
  const { pathname } = useLocation()
  useEffect(() => { followFor(user) }, [user])
  const here = (f: Followed) => pathname === `/devices/${encodeURIComponent(f.device)}`
  const waiting = all.filter((f) => !f.ended)
  const next = [...waiting.filter(here), ...waiting.filter((f) => !here(f))].slice(0, AT_ONCE)
  return next.map((f) => (
    <Follow key={`${f.device} ${f.since} ${f.after}`} change={f} say={!here(f) && all.filter((x) => x.since === f.since).length === 1} />
  ))
}

function Follow({ change, say }: { change: Followed; say: boolean }) {
  const { t } = useTranslation('common')
  const qc = useQueryClient()
  const words = useOutcomeWords()
  const q = useLaterOutcome(change.device, change)
  const result = q.data && q.data.state !== 'pending' ? q.data : undefined
  const ended = !!result || isFinalError(q.error)
  useEffect(() => {
    if (!ended) return
    endFollow(change, result) // first: it is read and said once, also when this effect runs again
    void qc.invalidateQueries({ queryKey: ['findings'] })
    void qc.invalidateQueries({ queryKey: ['inventory'] })
    if (say && result) words.toast(result, { said: `${t('outcome.lastChange', { time: fmtWhen(change.since) })}:` })
    // eslint-disable-next-line react-hooks/exhaustive-deps -- once, when it ended
  }, [ended])
  return null
}
