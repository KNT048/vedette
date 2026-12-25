// What the box reads from a source besides connections, in one line, and behind it when each kind of thing was last seen, what could
// not be read, and a test: the person types a wrong password on the device and the box says what arrived.
import { useEffect, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Drawer, DrawerFacts, DrawerSection } from '@/components/common/Drawer'
import { Button } from '@/components/ui/button'
import { api } from '@/lib/api'
import { fmtDateTime, fmtNumber } from '@/lib/format'
import { activityUrl, useSources } from './api'
import type { ActivityItem, ActivityResponse, LogSource } from './types'

/** The one line of the source list: a button, because the details are one press away. */
export function ReadsLine({ s, onOpen }: { s: LogSource; onOpen: () => void }) {
  const { t } = useTranslation('logs')
  // the box has not said it yet (a list read before an update of the box)
  if (!s.coverage) return null
  const over = s.coverage.over_24h > 0
  // the name starts with the words shown, so that speech input finds the button by them
  const words = `${t(`reads.${s.coverage.reads}`)}${over ? `, ${t('reads.over')}` : ''}`
  return (
    <button type="button" aria-label={t('reads.open', { words, name: s.name })} onClick={(e) => { e.stopPropagation(); onOpen() }}
      className="w-fit rounded-xs text-left text-caption text-muted underline decoration-faint decoration-dotted underline-offset-4 hover:text-accent hover:decoration-accent">
      {t(`reads.${s.coverage.reads}`)}{over ? <span className="text-warn">, {t('reads.over')}</span> : null}
    </button>
  )
}

const EVERY_MS = 5_000
const FOR_MS = 120_000
const key = (x: ActivityItem) => `${x.id}:${x.count}`
const refused = (x: ActivityItem) => x.type === 'signin' && x.ok === false

function TestIt({ source }: { source: LogSource }) {
  const { t } = useTranslation('logs')
  const sources = useSources()
  // `seen`: the rows there were when the test started; a row that takes more lines counts as arrived
  const [run, setRun] = useState<{ n: number; seen: Set<string>; lastLine: string | null } | null>(null)
  const [over, setOver] = useState(false)
  const [starting, setStarting] = useState(false)
  const [failed, setFailed] = useState(false)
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
      const items = await read()
      setOver(false)
      setRun({ n: Date.now(), seen: new Set(items.map(key)), lastLine: source.last_received })
    } catch {
      setFailed(true)
    } finally {
      setStarting(false)
    }
  }
  const done = ok.length > 0 || over
  const now = sources.data?.sources.find((s) => s.id === source.id)
  const linesCame = !!run && now?.last_received !== run.lastLine
  const list = (items: ActivityItem[]) => <ul className="grid gap-1">{items.slice(0, 3).map((x) => <li key={x.id} className="[overflow-wrap:anywhere]">{x.text}</li>)}</ul>
  return (
    <div className="grid justify-items-start gap-2 text-sm">
      <div role="status" aria-live="polite" className="grid gap-2">
        {!run ? null : ok.length ? <><p className="font-medium text-ok">{t('reads.test.arrived')}</p>{list(ok)}</>
          : !over ? <><p className="font-medium">{t('reads.test.do', { name: source.name })}</p><p className="text-muted">{t('reads.test.waiting')}</p></>
            : got.length ? <><p>{t('reads.test.other')}</p>{list(got)}</>
              : <p>{t(linesCame ? 'reads.test.lines' : 'reads.test.nothing', { name: source.name })}</p>}
        {failed || q.isError ? <p className="text-danger">{t('reads.test.failed')}</p> : null}
      </div>
      {!run || done ? <Button busy={starting} busyLabel={t('common:busy.starting')} onClick={() => void start()}>{t(run ? 'reads.test.again' : 'reads.test.start')}</Button> : null}
    </div>
  )
}

export function ReadsDrawer({ source, onClose }: { source: LogSource | null; onClose: () => void }) {
  const { t } = useTranslation('logs')
  if (!source) return null
  const c = source.coverage
  const when = (at: string | null) => (at ? <span className="tabular-nums">{fmtDateTime(at)}</span> : <span className="text-muted">{t('reads.never')}</span>)
  return (
    <Drawer open onOpenChange={(o) => { if (!o) onClose() }} title={t('reads.title', { name: source.name })}>
      {c.reads === 'none' ? <DrawerSection title={t(`reads.${c.reads}`)}><p className="text-sm text-muted">{t('reads.noneBody')}</p></DrawerSection> : <>
        <DrawerSection title={t('reads.facts')}>
          {c.reads === 'signins' ? <p className="mb-2 text-sm text-muted">{t('reads.signinsBody')}</p> : null}
          <DrawerFacts items={[
            { label: t('reads.signin'), value: when(c.signin_at) },
            { label: t('reads.refused'), value: when(c.refused_at) },
            ...(c.reads === 'changes' ? [{ label: t('reads.change'), value: when(c.change_at) }] : []),
          ]} />
        </DrawerSection>
        <DrawerSection title={t('reads.counts')}>
          <DrawerFacts items={[
            { label: t('reads.events'), value: <span className="tabular-nums">{fmtNumber(c.events_24h)}</span> },
            { label: t('reads.unread'), value: <span className="tabular-nums">{fmtNumber(c.unread_24h)}</span> },
            ...(c.over_24h > 0 ? [{ label: t('reads.overLimit'), value: <span className="tabular-nums">{fmtNumber(c.over_24h)}</span> }] : []),
          ]} />
          {c.over_24h > 0 ? <p className="mt-2 text-meta text-muted">{t('reads.overHint')}</p> : null}
        </DrawerSection>
        <DrawerSection title={t('reads.test.title')}><TestIt source={source} /></DrawerSection>
      </>}
    </Drawer>
  )
}
