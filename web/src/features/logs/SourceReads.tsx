// What the box reads from a source besides connections, in one line, and behind it when each kind of thing was last seen, what could
// not be read, a test (the person types a wrong password on the device and the box says what arrived), and, for a device the box
// has no reader for, what it learned about its lines (Learned.tsx).
import { useEffect, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Drawer, DrawerFacts, DrawerSection } from '@/components/common/Drawer'
import { Button } from '@/components/ui/button'
import { api } from '@/lib/api'
import { fmtDateTime, fmtNumber } from '@/lib/format'
import { useCan } from '@/lib/session'
import { cn } from '@/lib/utils'
import { useLearnNow } from '@/features/ai/api'
import { canStart } from '@/features/ai/logReads'
import { errorText } from '@/lib/errorText'
import { activityUrl, useLearnedWaiting, useSources } from './api'
import { shortName } from './catalog'
import { LEARNED_ID, LearnedSection, learns, missesRefused, underWay, useLearning } from './Learned'
import type { ActivityItem, ActivityResponse, LogSource } from './types'

/** The one line of the source list: a button, because the details are one press away. */
export function ReadsLine({ s, onOpen }: { s: LogSource; onOpen: () => void }) {
  const { t } = useTranslation('logs')
  const learned = s.coverage?.learned
  const like = useLearnedWaiting(learned === 'like').data?.items.find((x) => x.source_id === s.id)?.kind
  // the box has not said it yet (a list read before an update of the box)
  if (!s.coverage) return null
  const over = s.coverage.over_24h > 0
  // the name starts with the words shown, so that speech input finds the button by them
  const waits = learned === 'ready' || (learned === 'like' && !!like)
  const what = learned === 'used' ? t('reads.learnedUsed') : learned === 'ready' ? t('reads.learnedReady')
    : learned === 'like' && like ? t('reads.learnedLike', { kind: shortName(like) }) : t(`reads.${s.coverage.reads}`)
  const words = `${what}${over ? `, ${t('reads.over')}` : ''}`
  return (
    <button type="button" aria-label={t('reads.open', { words, name: s.name })} onClick={(e) => { e.stopPropagation(); onOpen() }}
      className={cn('w-fit rounded-xs text-left text-caption underline decoration-faint decoration-dotted underline-offset-4 hover:text-accent hover:decoration-accent', waits ? 'font-medium text-accent' : 'text-muted')}>
      {what}{over ? <span className="text-warn">, {t('reads.over')}</span> : null}
    </button>
  )
}

const EVERY_MS = 5_000
const FOR_MS = 120_000
const key = (x: ActivityItem) => `${x.id}:${x.count}`
const refused = (x: ActivityItem) => x.type === 'signin' && x.ok === false

/** learn: offered when lines came and no refused sign-in was read; the box is told when the person began to try. unread: the box has no way
 *  yet to read one, so the device is not to blame. */
function TestIt({ source, learn, unread }: { source: LogSource; learn: boolean; unread: boolean }) {
  const { t } = useTranslation('logs')
  const sources = useSources()
  // `seen`: the rows there were when the test started; a row that takes more lines counts as arrived
  const [run, setRun] = useState<{ n: number; seen: Set<string>; lastLine: string | null } | null>(null)
  const [over, setOver] = useState(false)
  const [starting, setStarting] = useState(false)
  const [failed, setFailed] = useState(false)
  const admin = useCan('admin')
  const learnNow = useLearnNow(source.id)
  const read = async () => (await api.get<ActivityResponse>(activityUrl({ window: '24h', source: source.id, offset: 0, limit: 50 }))).items
  const fresh = (items: ActivityItem[]) => items.filter((x) => !run?.seen.has(key(x)))
  const q = useQuery({
    queryKey: ['logs', 'test', source.id, run?.n],
    queryFn: read,
    enabled: !!run && !over,
    refetchInterval: (s) => (run && !over && !fresh(s.state.data ?? []).some(refused) ? EVERY_MS : false),
    gcTime: 0,
  })
  const got = run && q.data ? fresh(q.data) : []
  const ok = got.filter(refused)
  useEffect(() => {
    if (!run) return
    const id = setTimeout(() => { setOver(true); void sources.refetch() }, FOR_MS)
    return () => clearTimeout(id)
  }, [run]) // eslint-disable-line react-hooks/exhaustive-deps
  const start = async () => {
    setStarting(true)
    setFailed(false)
    try {
      const n = Date.now()
      const items = await read()
      setOver(false)
      setRun({ n, seen: new Set(items.map(key)), lastLine: source.last_received })
    } catch {
      setFailed(true)
    } finally {
      setStarting(false)
    }
  }
  const done = ok.length > 0 || over
  const now = sources.data?.sources.find((s) => s.id === source.id)
  const linesCame = !!run && now?.last_received !== run.lastLine
  const since = run ? new Date(run.n).toISOString() : ''
  // what an earlier run of the test asked for says nothing about this one
  const asked = learnNow.variables === since
  const offer = learn && !!run && over && !ok.length && (linesCame || got.length > 0) && !(asked && learnNow.isSuccess)
  // the part above says what happens next
  // (not a callback of mutate: this part is gone by the time the box answers, as the run is under way)
  const learnFrom = () => void learnNow.mutateAsync(since).then(() => document.getElementById(LEARNED_ID)?.focus(), () => {})
  const list = (items: ActivityItem[]) => <ul className="grid gap-1">{items.slice(0, 3).map((x) => <li key={x.id} className="[overflow-wrap:anywhere]">{x.text}</li>)}</ul>
  return (
    <div className="grid justify-items-start gap-2 text-sm">
      <div role="status" aria-live="polite" className="grid gap-2">
        {!run ? null : ok.length ? <><p className="font-medium text-ok">{t('reads.test.arrived')}</p>{list(ok)}</>
          : !over ? <><p className="font-medium">{t('reads.test.do', { name: source.name })}</p><p className="text-muted">{t('reads.test.waiting')}</p></>
            : got.length ? <><p>{t('reads.test.other')}</p>{list(got)}</>
              : <p>{t(linesCame ? (unread ? 'reads.test.unread' : 'reads.test.lines') : 'reads.test.nothing', { name: source.name })}</p>}
        {failed || q.isError ? <p className="text-danger">{t('reads.test.failed')}</p> : null}
        {asked && learnNow.error ? <p role="alert" className="text-danger">{errorText(learnNow.error)}</p> : null}
      </div>
      {offer ? <Button ai variant="primary" disabled={!admin} title={admin ? undefined : t('common:needRole', { role: t('common:role.admin') })} busy={learnNow.isPending} busyLabel={t('common:busy.starting')} onClick={learnFrom}>{t('reads.test.learn')}</Button> : null}
      {!run || done ? <Button busy={starting} busyLabel={t('common:busy.starting')} onClick={() => void start()}>{t(run ? 'reads.test.again' : 'reads.test.start')}</Button> : null}
    </div>
  )
}

export function ReadsDrawer({ source, onClose }: { source: LogSource | null; onClose: () => void }) {
  return source ? <Details key={source.id} source={source} onClose={onClose} /> : null
}

function Details({ source, onClose }: { source: LogSource; onClose: () => void }) {
  const { t } = useTranslation('logs')
  const learning = useLearning(source)
  const { q, view, run, aiOn } = learning
  const c = source.coverage
  const learnable = !!view?.learnable
  // a device without a reader is read once the box learned its lines
  const reads = c.reads !== 'none' || !!view?.used
  // while the lines are looked at, only the part above speaks
  const looking = !!view && !view.like && !view.ready && underWay(run, view) && !(run?.state === 'waiting' && run.reason)
  // "Learn from these lines" only where it can be pressed with effect
  const offer = learnable && aiOn === true && !!run && canStart(run.stopped) && !view?.like && !view?.ready && run.state !== 'running' && run.state !== 'waiting'
  const when = (at: string | null) => (at ? <span className="tabular-nums">{fmtDateTime(at)}</span> : <span className="text-muted">{t('reads.never')}</span>)
  return (
    <Drawer open onOpenChange={(o) => { if (!o) onClose() }} title={t('reads.title', { name: source.name })}>
      <LearnedSection source={source} learning={learning} />
      {reads ? <>
        <DrawerSection title={t('reads.facts')}>
          {c.reads === 'signins' && !view?.used ? <p className="mb-2 text-sm text-muted">{t('reads.signinsBody')}</p> : null}
          <DrawerFacts items={[
            { label: t('reads.signin'), value: when(c.signin_at) },
            { label: t('reads.refused'), value: when(c.refused_at) },
            ...(c.reads === 'changes' ? [{ label: t('reads.change'), value: when(c.change_at) }] : []),
          ]} />
        </DrawerSection>
        <DrawerSection title={t('reads.counts')}>
          <DrawerFacts items={[
            { label: t('reads.events'), value: <span className="tabular-nums">{fmtNumber(c.events_24h)}</span> },
            ...(c.over_24h > 0 ? [{ label: t('reads.overLimit'), value: <span className="tabular-nums">{fmtNumber(c.over_24h)}</span> }] : []),
          ]} />
          {c.over_24h > 0 ? <p className="mt-2 text-meta text-muted">{t('reads.overHint')}</p> : null}
        </DrawerSection>
      </> : null}
      {looking ? null : reads || learnable ? <DrawerSection title={t('reads.test.title')}><TestIt source={source} learn={offer} unread={offer || (learnable && missesRefused(source, view))} /></DrawerSection>
        // not before the box has said whether it can learn this device
        : !q.isPending && !learns(view) ? <DrawerSection title={t(`reads.${c.reads}`)}><p className="text-sm text-muted">{t('reads.noneBody')}</p></DrawerSection> : null}
    </Drawer>
  )
}
