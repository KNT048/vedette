import { useEffect, useRef } from 'react'
import { Sparkles, Square, X } from 'lucide-react'
import { useNavigate } from 'react-router'
import { toast } from 'sonner'
import { useTranslation } from 'react-i18next'
import { Notice } from '@/components/common/PageHeader'
import { EmptyState, ModuleOff, QueryState } from '@/components/common/States'
import { BusyNote } from '@/components/common/BusyNote'
import { Button } from '@/components/ui/button'
import { Textarea } from '@/components/ui/input'
import { ApiError } from '@/lib/api'
import { errorText } from '@/lib/errorText'
import { cn } from '@/lib/utils'
import { ASK_DRAFT, useAsk, useAsking, useConversation, useSuggestions } from './api'
import { Answer, Asked } from './AskAnswer'
import { AskSteps } from './AskSteps'
import { ToSettings, useAiGate } from './parts'

// The box's limit for a question (modules/ai ask.go askQuestionMax; POST /ai/ask refuses longer with invalid_question) and for the
// questions of one conversation (AskTurns; 409 conversation_full).
const ASK_MAX = 2000
const ASK_TURNS = 30

/** The conversation on screen, null while the page is not open: an answer that comes later has to know what the person looks at by then. */
const view: { now: { id: string | null; select: (id: string | null) => void; answered: (q: string) => void } | null } = { now: null }

export interface About { kind: 'device' | 'finding' | 'incident'; id: string }

/**
 * S-AI-5: the open conversation, oldest question first, then the question box; a question asked in it follows it (the box sends the
 * earlier turns with it, so "which of those has RDP?" works). `q` is held by the page, so a half-typed question survives a look at
 * another page. `about` is what the person came from: it goes with the first question of a new conversation only.
 */
export function AskChat({ id, select, q, setQ, about, dropAbout }: { id: string | null; select: (id: string | null) => void; q: string; setQ: (v: string) => void; about: About | null; dropAbout: () => void }) {
  const { t } = useTranslation('ai')
  const gate = useAiGate('operator', 'ask-my-data')
  if (gate.state === 'off') return <ModuleOff module="ai" />
  if (gate.state === 'unconfigured' || gate.state === 'unassigned') {
    return <EmptyState icon={Sparkles} title={t(`gate.${gate.text}`)} info={t(`gate.${gate.text}Info`, { defaultValue: '' }) || undefined}>{t(`gate.${gate.text}Body`)} <ToSettings state={gate.text} job="ask-my-data" /></EmptyState>
  }
  return <Thread id={id} select={select} q={q} setQ={setQ} about={about} dropAbout={dropAbout} />
}

/** One conversation: its turns, then the question box. A new conversation starts with the box and up to three questions worth asking. */
function Thread({ id, select, q, setQ, about, dropAbout }: Parameters<typeof AskChat>[0]) {
  const { t, i18n } = useTranslation('ai')
  const gate = useAiGate('operator', 'ask-my-data')
  const conv = useConversation(id)
  const navigate = useNavigate()
  const held = useRef(q)
  useEffect(() => { held.current = q })
  useEffect(() => {
    const mine = { id, select, answered: (x: string) => { if (held.current === x) setQ('') } }
    view.now = mine
    return () => { if (view.now === mine) view.now = null }
  })
  const ask = useAsk((v, r) => {
    const from = v.conversation_id ?? null
    const now = view.now
    if (r) { // answered: it is no draft any more, whichever page is open
      try { if (sessionStorage.getItem(ASK_DRAFT) === v.question) sessionStorage.removeItem(ASK_DRAFT) } catch { /* storage blocked */ }
      now?.answered(v.question)
    }
    if (now && now.id === from) {
      if (r && !from) now.select(r.conversation_id)
      return
    }
    // the person is somewhere else by now: they are told, never moved
    const to = r?.conversation_id ?? from
    const action = to ? { label: t('chat.open'), onClick: () => void navigate(`/assistant?c=${encodeURIComponent(to)}`) } : undefined
    if (r) toast.success(t('chat.ready'), { description: v.question, action })
    else { now?.answered(v.question); toast.error(t('ask.failed'), { description: v.question, action }) }
  })
  const asking = useAsking()
  const turns = conv.data?.turns ?? []
  // The answer just given is shown at once, before the conversation is read again (no flash of the thread without it), and as it came
  // back (the memories it suggested are said only then). A question asked elsewhere is not shown in this conversation.
  const mine = ask.data && ask.data.conversation_id === id ? ask.data : null
  const shown = mine ? (turns.some((x) => x.id === mine.id) ? turns.map((x) => (x.id === mine.id ? mine : x)) : [...turns, mine]) : turns
  const asked = asking ?? ask.variables
  const here = (asked?.conversation_id ?? null) === id
  const running = !!asking
  const pending = running && here
  const failed = !running && ask.error && here ? ask.error : null
  const gone = conv.error instanceof ApiError && conv.error.code === 'conversation_not_found' && shown.length === 0
  const atLimit = shown.length >= ASK_TURNS
  const long = q.length > ASK_MAX
  const fresh = !id && !shown.length && !pending && !failed
  const chip = !id ? about : null
  const suggestions = useSuggestions(fresh && !chip && gate.canRun)
  const suggested = (suggestions.data?.items ?? []).filter((s) => i18n.exists(`ai:suggest.${s.key}`)).slice(0, 3)
    .map((s) => t(`suggest.${s.key}`, { device: s.device, interpolation: { escapeValue: false } }))
  const end = useRef<HTMLDivElement>(null)
  useEffect(() => { if (shown.length > 1 || pending) end.current?.scrollIntoView({ block: 'nearest', behavior: 'smooth' }) }, [shown.length, pending])

  function run(text: string) {
    if (text.trim().length < 3 || text.length > ASK_MAX || atLimit) return
    ask.mutate({ question: text, progress_id: crypto.randomUUID(), abort: new AbortController(), ...(id ? { conversation_id: id } : chip ? { about: chip } : {}) })
  }
  // The question is still held by the page, so it is back in the box as soon as nothing runs.
  function stop() {
    asking?.abort.abort()
    ask.reset()
  }

  function back() {
    select(asked?.conversation_id ?? null)
  }

  if (gone) return <EmptyState title={t('chat.gone')} action={<Button variant="primary" onClick={() => select(null)}>{t('chat.new')}</Button>}>{t('chat.goneBody')}</EmptyState>
  const composer = atLimit ? (
    <Notice tone="accent" className="mb-0" title={t('chat.full', { n: ASK_TURNS })} actions={<Button size="sm" variant="primary" onClick={() => select(null)}>{t('chat.new')}</Button>}>{t('chat.fullBody')}</Notice>
  ) : (
    <form className="grid gap-1.5" onSubmit={(e) => { e.preventDefault(); if (!running) run(q) }}>
      {chip ? (
        <p className="flex w-fit items-center gap-1 rounded-full bg-selected py-0.5 pr-1 pl-3 text-meta text-ink">
          {t(`about.${chip.kind}`)}
          <Button size="icon" variant="ghost" className="size-6 rounded-full sm:size-6" aria-label={t('about.remove')} title={t('about.remove')} onClick={dropAbout}><X aria-hidden /></Button>
        </p>
      ) : null}
      <label htmlFor="ai-q" className="sr-only">{id ? t('chat.followLabel') : t('ask.label')}</label>
      <div className={cn('flex items-end gap-2 rounded-xl border bg-surface p-1.5 pl-3 shadow-sm transition-[border-color,box-shadow] duration-(--motion-fast) focus-within:border-accent focus-within:ring-3 focus-within:ring-accent-soft',
        long ? 'border-danger' : 'border-control')}>
        <Textarea id="ai-q" rows={1} value={running ? '' : q} onChange={(e) => setQ(e.target.value)} maxLength={ASK_MAX} disabled={!gate.canRun} readOnly={running}
          onKeyDown={(e) => { if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) { e.preventDefault(); e.currentTarget.form?.requestSubmit() } }}
          placeholder={id ? t('chat.followPlaceholder') : t('ask.placeholder')} aria-invalid={long ? true : undefined} aria-describedby={long ? 'ai-q-error' : undefined}
          className="max-h-48 min-h-9 flex-1 resize-none border-0 bg-transparent px-0 py-1.5 shadow-none [field-sizing:content] hover:border-0 focus-visible:ring-0" />
        <Button ai type="submit" variant="primary" disabled={!gate.canRun || q.trim().length < 3 || long} busy={running} busyLabel={t('common:busy.asking')} title={gate.reason}>{t('ask.submit')}</Button>
      </div>
      {long ? <p id="ai-q-error" className="px-1 text-meta text-danger">{t('ask.tooLong', { max: ASK_MAX, n: q.length })}</p>
        : q.length >= ASK_MAX * 0.8 ? <p className="px-1 text-right text-caption tabular-nums text-faint">{t('ask.count', { n: q.length, max: ASK_MAX })}</p> : null}
    </form>
  )
  return (
    <div className="grid min-w-0 grid-cols-[minmax(0,1fr)] content-start gap-6">
      {id && conv.isPending ? <QueryState query={conv}>{() => null}</QueryState> : null}
      {fresh ? <h2 className="pt-6 text-center text-lg font-semibold text-ink sm:pt-12">{t('chat.hello')}</h2> : null}
      {shown.length ? (
        <ol aria-label={t('chat.threadLabel', { title: conv.data?.title ?? shown[0]!.question })} className="grid grid-cols-[minmax(0,1fr)] gap-10">
          {shown.map((r) => <li key={r.id} className="min-w-0"><Answer r={r} /></li>)}
        </ol>
      ) : null}
      {pending ? (
        <div className="grid gap-3">
          <Asked question={asked?.question ?? ''} />
          {asked?.progress_id ? <AskSteps id={asked.progress_id} /> : null}
        </div>
      ) : null}
      {/* A question can take up to two minutes (modules/ai askDefaultTimeout); say so while it runs */}
      <div className={running ? 'flex flex-wrap items-center justify-between gap-2' : 'sr-only'}>
        <BusyNote busy={running}>{here ? t('ask.working') : t('chat.elsewhere', { q: asked?.question ?? '', interpolation: { escapeValue: false } })}</BusyNote>
        {running ? (
          <div className="flex gap-2">
            {here ? null : <Button size="sm" onClick={back}>{t('chat.open')}</Button>}
            <Button size="sm" onClick={stop}><Square aria-hidden />{t('ask.stop')}</Button>
          </div>
        ) : null}
      </div>
      {failed ? (
        <div className="grid gap-3" role="region" aria-label={t('ask.answerFor', { q: ask.variables?.question ?? '' })}>
          <Asked question={ask.variables?.question ?? ''} />
          <Notice tone="danger" role="alert" className="mb-0" title={t('ask.failed')}>{errorText(failed)}</Notice>
        </div>
      ) : null}
      <div ref={end} />
      {/* the box stays in reach at the foot of a long conversation */}
      <div className={cn('grid gap-3', !fresh && 'sticky bottom-0 z-10 -mx-1 bg-paper/95 px-1 pt-2 pb-4 backdrop-blur-sm')}>
        {composer}
        {fresh && suggested.length ? (
          <div role="group" aria-label={t('ask.suggested')} className="flex flex-wrap justify-center gap-2">
            {suggested.map((text) => (
              <Button ai key={text} size="sm" className="h-auto min-h-8 whitespace-normal rounded-full py-1 text-left" disabled={!gate.canRun || running} busy={running && asked?.question === text} busyLabel={t('common:busy.asking')} title={gate.reason} onClick={() => { setQ(text); run(text) }}>{text}</Button>
            ))}
          </div>
        ) : null}
      </div>
    </div>
  )
}
