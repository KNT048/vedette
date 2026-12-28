// Slot `logs.panels` (S-AI-4): the AI watch. One line says whether it watches and what it did last; under it its notes, newest
// first. The AI's words are inside the block that marks them as the AI's; what became of them is said by the box outside it.
import { useState } from 'react'
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { AiBlock } from '@/components/common/AiBlock'
import { DataTable } from '@/components/common/DataTable'
import { ExpandToggle } from '@/components/common/ListParts'
import { useListParams } from '@/components/common/listParams'
import { Section } from '@/components/common/PageHeader'
import { EmptyState, QueryState } from '@/components/common/States'
import { Button } from '@/components/ui/button'
import { Collapse } from '@/components/ui/collapse'
import { useCan } from '@/lib/session'
import { StoredLines } from '@/features/logs/StoredLines'
import { useLogWatch, useLookNow } from './api'
import { StopNote } from './logParts'
import { canStart, saidBefore, when } from './logReads'
import { ActionError } from './parts'
import type { LogNote, LogRef, LogWatch as Watch } from './types'

const PAGE = 20

export default function LogWatch() {
  const { t } = useTranslation(['ai', 'common'])
  const can = useCan('operator')
  const list = useListParams('watch')
  const size = Math.min(list.size ?? PAGE, 100)
  const q = useLogWatch(list.page * size, size)
  const look = useLookNow()
  return (
    <Section label={t('logAi.watch.label')} stories={['S-AI-4']}>
      <QueryState query={q}>
        {(w) => (
          <div className="grid gap-3">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <State w={w} />
              {canStart(w.stopped) ? (
                <Button ai onClick={() => look.mutate()} disabled={!can} title={can ? undefined : t('common:needRole', { role: t('common:role.operator') })} busy={look.isPending || w.busy} busyLabel={t('logAi.watch.looking')}>{t('logAi.watch.look')}</Button>
              ) : null}
            </div>
            <ActionError error={look.error} />
            <DataTable<LogNote> urlKey="watch" caption={t('logAi.watch.notes')} data={w.notes} pageSize={PAGE} server={{ total: w.total, list, max: 100 }}
              columns={[{ id: 'at', header: t('logAi.watch.col'), accessorKey: 'at' }]} list={(n) => <Note n={n} before={saidBefore(n, w.notes)} />}
              empty={<EmptyState title={t('logAi.watch.empty')}>{t('logAi.watch.emptyBody')}</EmptyState>} />
          </div>
        )}
      </QueryState>
    </Section>
  )
}

/** Whether it watches, what the last look did, what waits and how often it looks. */
function State({ w }: { w: Watch }) {
  const { t } = useTranslation('ai')
  const last = w.last
  const lastLine = !last ? t('logAi.watch.never')
    : last.called ? t('logAi.watch.called', { time: when(last.at) })
      : last.read ? t('logAi.watch.last', { time: when(last.at), count: last.read }) : t('logAi.watch.lastDay', { time: when(last.at) })
  const pace = w.looks_a_day === 1 ? t('logAi.watch.paceOnce') : w.looks_a_day === 2 ? t('logAi.watch.paceTwice') : t('logAi.watch.pace', { count: w.looks_a_day })
  const rest = [
    w.waiting ? t('logAi.watch.waiting', { count: w.waiting }) : '',
    w.next_at && !w.stopped && !w.retry ? t('logAi.watch.next', { time: when(w.next_at) }) : '',
    w.looks_a_day && !w.stopped ? pace : '',
  ].filter(Boolean)
  // a try is waited for only while the button could start one now
  const retry = !w.busy && canStart(w.stopped) ? w.retry : null
  return (
    <div data-testid="watch-state" role="status" className="grid min-w-0 flex-1 basis-64 gap-0.5 text-sm">
      <div className="font-medium text-ink">
        {w.busy ? <p>{t('logAi.watch.busy')}</p>
          : w.stopped ? <StopNote stopped={w.stopped} lead={w.stopped.since ? t('logAi.watch.stopped', { time: when(w.stopped.since) }) : t('logAi.watch.stoppedNow')} />
            : <p>{lastLine}</p>}
      </div>
      {w.stopped && last ? <p className="text-meta text-muted">{lastLine}</p> : null}
      {retry ? <p className="text-warn [overflow-wrap:anywhere]">{w.stopped?.code === 'model_failing' ? t('logAi.watch.tries', { time: when(retry.at) }) : t('logAi.watch.retry', { reason: retry.reason, time: when(retry.at) })}</p> : null}
      {w.held_back ? <p className="font-medium text-warn">{t('logAi.watch.held', { count: w.held_back })}</p> : null}
      {rest.length ? <p className="text-meta text-muted">{rest.join(' ')}</p> : null}
    </div>
  )
}

/** A look that called nobody, or said what an earlier one said, is one line, its words behind it: what is new to a person stands out
 *  in a day of looks. */
function Note({ n, before }: { n: LogNote; before?: LogNote | undefined }) {
  const { t } = useTranslation('ai')
  const [open, setOpen] = useState(false)
  const time = when(n.at)
  const none = n.state !== 'failed' && n.call === 'no'
  const quiet = none || !!before
  const what = n.call && !none && n.what && n.what !== 'nothing' ? t(`logAi.note.what.${n.what}`) : ''
  const call = !n.call ? '' : what ? t('logAi.note.callWhat', { call: t(`logAi.note.call.${n.call}`), what }) : t(`logAi.note.call.${n.call}`)
  const line = before ? t('logAi.note.again', { call, time: when(before.at) }) : call
  const words = (
    <AiBlock model={n.model}>
      {call && !quiet ? <p className="font-semibold">{call}</p> : null}
      {n.says ? <p className="[overflow-wrap:anywhere]">{n.says}</p> : null}
      {n.innocent ? <p className="text-muted [overflow-wrap:anywhere]">{t('logAi.note.innocent', { text: n.innocent })}</p> : null}
      {n.not_checked.length ? <NotChecked items={n.not_checked} id={n.id} time={time} /> : null}
    </AiBlock>
  )
  return (
    <article aria-label={t('logAi.note.label', { time })} className="grid gap-2 text-sm">
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <p className="min-w-0 text-meta text-muted [overflow-wrap:anywhere]">
          <time dateTime={n.at} className="mr-2 font-medium text-ink tabular-nums">{time}</time>
          {[n.sources.join(', '), n.by ? t('logAi.note.by', { user: n.by }) : ''].filter(Boolean).join(', ')}
        </p>
        {n.story ? <Link to={`/incidents/${encodeURIComponent(n.story)}`} className="link text-meta font-medium">{t('logAi.note.partOf')}</Link> : null}
        {quiet ? <ExpandToggle open={open} onToggle={() => setOpen((v) => !v)} controls={`${n.id}-words`} label={t('logAi.note.quietOf', { call: line, time })}>{line}</ExpandToggle> : null}
      </div>
      {n.state === 'failed' ? <p className="text-warn">{t('logAi.note.failed', { reason: n.reason })}</p>
        : quiet ? <Collapse id={`${n.id}-words`} open={open}>{words}</Collapse> : words}
      {/* each fact once: a note that is part of an incident says so by its link alone */}
      {[n.who ? t('logAi.note.about', { who: n.who }) : '', n.story || before ? '' : n.outcome_text].filter(Boolean).map((x) => <p key={x} className="[overflow-wrap:anywhere]">{x}</p>)}
      {n.tried_to_instruct ? <p className="font-medium text-warn">{t('logAi.note.instruct')}</p> : null}
      {n.withheld ? <p className="text-muted">{t('logAi.note.withheld', { count: n.withheld })}</p> : null}
      {n.lines.length ? <NoteLines refs={n.lines} time={time} /> : null}
    </article>
  )
}

function NotChecked({ items, id, time }: { items: string[]; id: string; time: string }) {
  const { t } = useTranslation('ai')
  const [open, setOpen] = useState(false)
  return (
    <div>
      <ExpandToggle open={open} onToggle={() => setOpen((v) => !v)} controls={`${id}-unchecked`} label={t('logAi.note.notCheckedOf', { time })}>{t('logAi.note.notChecked')}</ExpandToggle>
      <Collapse id={`${id}-unchecked`} open={open} className="pt-1">
        <ul className="grid list-disc gap-0.5 pl-5">{items.map((x, i) => <li key={i} className="[overflow-wrap:anywhere]">{x}</li>)}</ul>
      </Collapse>
    </div>
  )
}

function NoteLines({ refs, time }: { refs: LogRef[]; time: string }) {
  const { t } = useTranslation('ai')
  const [open, setOpen] = useState(false)
  return (
    <div className="grid justify-items-start gap-1.5">
      <ExpandToggle open={open} onToggle={() => setOpen((v) => !v)} label={t('logAi.note.linesOf', { count: refs.length, time })}>{t('logAi.note.lines', { count: refs.length })}</ExpandToggle>
      {open ? <StoredLines refs={refs.map((x) => x.ref)} heads /> : null}
    </div>
  )
}
