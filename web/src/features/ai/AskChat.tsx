import { useEffect, useRef, useState } from 'react'
import { ChevronRight, Plus, Search, Sparkles, Trash2 } from 'lucide-react'
import { Link, useSearchParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Card } from '@/components/common/Card'
import { Notice } from '@/components/common/PageHeader'
import { InfoTip } from '@/components/common/InfoTip'
import { RowTitle } from '@/components/common/ListParts'
import { AiBlock } from '@/components/common/AiBlock'
import { DataTable, type ColumnDef } from '@/components/common/DataTable'
import { EmptyState, ModuleOff, QueryState } from '@/components/common/States'
import { Chip } from '@/components/common/StatusChip'
import { BusyNote } from '@/components/common/BusyNote'
import { Button } from '@/components/ui/button'
import { Dialog, DialogClose, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { Input, Textarea } from '@/components/ui/input'
import { ApiError } from '@/lib/api'
import { fmtNumber, fmtRelative } from '@/lib/format'
import { cn } from '@/lib/utils'
import { useCan } from '@/lib/session'
import { useAsk, useConversation, useConversations, useDeleteConversation } from './api'
import { ActionError, ToSettings, useAiGate } from './parts'
import type { AskResult, Conversation } from './types'
import { errorText } from '@/lib/errorText'

// The box's limit for a question (modules/ai ask.go askQuestionMax; POST /ai/ask refuses longer with invalid_question) and for the
// questions of one conversation (AskTurns; 409 conversation_full).
const ASK_MAX = 500
const ASK_TURNS = 30
const SUGGESTED = ['rdp', 'unapproved', 'confirmed', 'nas', 'camera', 'oldOs'] as const

/**
 * S-AI-5: "Ask your data" as conversations. The list holds the person's own conversations (most recently used first, with a search);
 * the thread shows the open one, oldest question first, and a question asked in it follows it: the box sends the earlier turns with it,
 * so "which of those has RDP?" works. The open conversation is in the address (?c=), so a reload or a shared link reopens it. `q` is
 * held by the page: switching tabs unmounts this one, and a half-typed question must survive.
 */
export function AskChat({ q, setQ }: { q: string; setQ: (v: string) => void }) {
  const { t } = useTranslation('ai')
  const gate = useAiGate('operator', 'ask-my-data')
  const [params, setParams] = useSearchParams()
  const open = params.get('c')
  const select = (id: string | null) => setParams((p) => { if (id) p.set('c', id); else p.delete('c'); return p })
  if (gate.state === 'off') return <ModuleOff module="ai" />
  if (gate.state === 'unconfigured' || gate.state === 'unassigned') {
    return <EmptyState icon={Sparkles} title={t(`gate.${gate.text}`)} info={t(`gate.${gate.text}Info`, { defaultValue: '' }) || undefined}>{t(`gate.${gate.text}Body`)} <ToSettings state={gate.text} job="ask-my-data" /></EmptyState>
  }
  return (
    // a phone: the thread first, the conversations under it; from lg the list is a column on the left
    <div className="grid grid-cols-[minmax(0,1fr)] gap-8 lg:grid-cols-[15rem_minmax(0,1fr)] lg:gap-10">
      <Conversations open={open} select={select} enabled={gate.state !== 'loading'} />
      <Thread id={open} select={select} q={q} setQ={setQ} />
    </div>
  )
}

/** The person's conversations: "New conversation", a search on the titles, and each one with its size and last use. */
function Conversations({ open, select, enabled }: { open: string | null; select: (id: string | null) => void; enabled: boolean }) {
  const { t } = useTranslation('ai')
  const list = useConversations(enabled)
  const canAsk = useCan('operator')
  const [filter, setFilter] = useState('')
  const [del, setDel] = useState<Conversation | null>(null)
  const items = list.data?.items ?? []
  const needle = filter.trim().toLowerCase()
  const rows = needle ? items.filter((c) => c.title.toLowerCase().includes(needle)) : items
  return (
    <nav aria-label={t('chat.listLabel')} className="order-last grid content-start gap-3 lg:order-first lg:sticky lg:top-20 lg:max-h-[calc(100vh-7rem)] lg:overflow-y-auto">
      <Button onClick={() => select(null)} aria-current={open ? undefined : 'page'} className="justify-start"><Plus aria-hidden />{t('chat.new')}</Button>
      {items.length > 5 ? (
        <div className="relative">
          <Search aria-hidden className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-faint" />
          <Input type="search" value={filter} onChange={(e) => setFilter(e.target.value)} aria-label={t('chat.filter')} placeholder={t('chat.filter')} className="h-9 pl-8 sm:h-8" />
        </div>
      ) : null}
      <QueryState query={list}>
        {() => items.length === 0 ? <p className="px-1 text-meta text-faint">{t('chat.none')}</p>
          : rows.length === 0 ? <p className="px-1 text-meta text-faint">{t('chat.noMatch', { q: filter.trim() })}</p> : (
            <div className="grid gap-1.5">
              <p className="px-2 text-caption font-medium text-faint">{t('chat.recent')}</p>
              <ul className="grid gap-0.5">
                {rows.map((c) => (
                  <li key={c.id} className={cn('group relative flex items-start gap-1 rounded-md transition-colors duration-(--motion-fast)', c.id === open ? 'bg-selected' : 'hover:bg-sunken')}>
                    <button type="button" onClick={() => select(c.id)} aria-current={c.id === open ? 'page' : undefined} className="grid min-w-0 flex-1 gap-0.5 rounded-md px-2 py-1.5 text-left focus-visible:outline-2 focus-visible:outline-accent">
                      <span className={cn('truncate text-sm', c.id === open ? 'font-medium text-ink' : 'text-ink')} title={c.title}>{c.title}</span>
                      <span className="text-caption text-faint">{t('chat.meta', { count: c.turns, time: fmtRelative(c.updated_at) })}</span>
                    </button>
                    {/* An icon, so the title keeps the width; shown on hover or focus where a pointer can hover, always on touch screens */}
                    {canAsk ? <Button size="icon" variant="ghost" className="mt-0.5 shrink-0 text-faint hover:text-danger [@media(hover:hover)]:opacity-0 [@media(hover:hover)]:group-hover:opacity-100 [@media(hover:hover)]:focus-visible:opacity-100" aria-label={t('chat.removeNamed', { title: c.title })} title={t('chat.remove')} onClick={() => setDel(c)}><Trash2 aria-hidden className="size-4" /></Button> : null}
                  </li>
                ))}
              </ul>
            </div>
          )}
      </QueryState>
      <p className="px-1 text-caption text-faint">{t('chat.kept', { n: 50 })}</p>
      {del ? <RemoveDialog c={del} onClose={() => setDel(null)} onRemoved={() => { if (del.id === open) select(null) }} /> : null}
    </nav>
  )
}

function RemoveDialog({ c, onClose, onRemoved }: { c: Conversation; onClose: () => void; onRemoved: () => void }) {
  const { t } = useTranslation('ai')
  const remove = useDeleteConversation()
  return (
    <Dialog open onOpenChange={(o) => { if (!o) onClose() }}>
      <DialogContent title={t('chat.removeTitle')} description={t('chat.removeBody', { title: c.title, count: c.turns })}>
        <ActionError error={remove.error} />
        <DialogFooter>
          <DialogClose asChild><Button>{t('common:cancel')}</Button></DialogClose>
          <Button variant="danger" busy={remove.isPending} busyLabel={t('common:busy.removing')} onClick={() => remove.mutate(c.id, { onSuccess: () => { onRemoved(); onClose(); toast.success(t('chat.removed')) } })}>{t('chat.removeConfirm')}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

/** One conversation: its turns, oldest first, then the question box. A new conversation starts with what to ask and the suggested
 *  questions as chips that ask at once. */
function Thread({ id, select, q, setQ }: { id: string | null; select: (id: string | null) => void; q: string; setQ: (v: string) => void }) {
  const { t } = useTranslation('ai')
  const gate = useAiGate('operator', 'ask-my-data')
  const conv = useConversation(id)
  const ask = useAsk()
  const turns = conv.data?.turns ?? []
  // The answer just given is shown at once, before the conversation is read again (no flash of the thread without it), and as it came
  // back (the memories it suggested are said only then). A question asked elsewhere is not shown in this conversation.
  const mine = ask.data && ask.data.conversation_id === id ? ask.data : null
  const shown = mine ? (turns.some((x) => x.id === mine.id) ? turns.map((x) => (x.id === mine.id ? mine : x)) : [...turns, mine]) : turns
  const here = (ask.variables?.conversation_id ?? null) === id
  const pending = ask.isPending && here
  const failed = !ask.isPending && ask.error && here ? ask.error : null
  const gone = conv.error instanceof ApiError && conv.error.code === 'conversation_not_found' && shown.length === 0
  const full = shown.length >= ASK_TURNS
  const long = q.length > ASK_MAX
  const fresh = !id && !shown.length && !pending && !failed
  const end = useRef<HTMLDivElement>(null)
  useEffect(() => { if (shown.length > 1 || pending) end.current?.scrollIntoView({ block: 'nearest', behavior: 'smooth' }) }, [shown.length, pending])

  function run(text: string) {
    if (text.trim().length < 3 || text.length > ASK_MAX || full) return
    ask.mutate({ question: text, ...(id ? { conversation_id: id } : {}) }, {
      onSuccess: (r) => { setQ(''); if (!id) select(r.conversation_id) },
    })
  }

  if (gone) return <EmptyState title={t('chat.gone')} action={<Button variant="primary" onClick={() => select(null)}>{t('chat.new')}</Button>}>{t('chat.goneBody')}</EmptyState>
  const hintId = 'ai-q-hint'
  const composer = full ? (
    <Notice tone="accent" className="mb-0" title={t('chat.full', { n: ASK_TURNS })} actions={<Button size="sm" variant="primary" onClick={() => select(null)}>{t('chat.new')}</Button>}>{t('chat.fullBody')}</Notice>
  ) : (
    <form className="grid gap-1.5" onSubmit={(e) => { e.preventDefault(); run(q) }}>
      <label htmlFor="ai-q" className="sr-only">{id ? t('chat.followLabel') : t('ask.label')}</label>
      <div className={cn('flex items-end gap-2 rounded-xl border bg-surface p-1.5 pl-3 shadow-sm transition-[border-color,box-shadow] duration-(--motion-fast) focus-within:border-accent focus-within:ring-3 focus-within:ring-accent-soft',
        long ? 'border-danger' : 'border-control')}>
        <Textarea id="ai-q" rows={1} value={q} onChange={(e) => setQ(e.target.value)} maxLength={ASK_MAX} disabled={!gate.canRun}
          onKeyDown={(e) => { if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) { e.preventDefault(); e.currentTarget.form?.requestSubmit() } }}
          placeholder={id ? t('chat.followPlaceholder') : t('ask.placeholder')} aria-invalid={long ? true : undefined} aria-describedby={long ? 'ai-q-error' : hintId}
          className="max-h-48 min-h-9 flex-1 resize-none border-0 bg-transparent px-0 py-1.5 shadow-none [field-sizing:content] hover:border-0 focus-visible:ring-0" />
        <Button ai type="submit" variant="primary" disabled={!gate.canRun || q.trim().length < 3 || long} busy={ask.isPending} busyLabel={t('common:busy.asking')} title={gate.reason}>{t('ask.submit')}</Button>
      </div>
      {long ? <p id="ai-q-error" className="px-1 text-meta text-danger">{t('ask.tooLong', { max: ASK_MAX, n: q.length })}</p> : (
        <p id={hintId} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 px-1 text-caption text-faint">
          <span className="inline-flex items-center gap-1">{id ? t('chat.followHint') : t('ask.hint')}<InfoTip topic={id ? t('chat.followLabel') : t('ask.label')}>{id ? t('chat.followInfo') : t('ask.hintInfo')}</InfoTip></span>
          {q.length >= ASK_MAX * 0.8 ? <span id="ai-q-count" className="tabular-nums">{t('ask.count', { n: q.length, max: ASK_MAX })}</span> : null}
        </p>
      )}
    </form>
  )
  return (
    <div className="mx-auto grid w-full max-w-3xl min-w-0 grid-cols-[minmax(0,1fr)] content-start gap-6">
      {id && conv.isPending ? <QueryState query={conv}>{() => null}</QueryState> : null}
      {fresh ? (
        <div className="grid justify-items-center gap-2 pt-6 pb-2 text-center sm:pt-12">
          <span aria-hidden className="mb-1 grid size-10 place-items-center rounded-xl bg-accent-soft text-accent"><Sparkles className="size-5" strokeWidth={1.9} /></span>
          <h2 className="text-lg font-semibold text-ink">{t('chat.hello')}</h2>
        </div>
      ) : null}
      {shown.length ? (
        <ol aria-label={t('chat.threadLabel', { title: conv.data?.title ?? shown[0]!.question })} className="grid gap-10">
          {shown.map((r) => <li key={r.id}><Answer r={r} /></li>)}
        </ol>
      ) : null}
      {pending ? <Asked question={ask.variables?.question ?? ''} /> : null}
      {/* A question can take up to two minutes (modules/ai askDefaultTimeout); say so while it runs */}
      <BusyNote busy={pending}>{t('ask.working')}</BusyNote>
      {failed ? (
        <div className="grid gap-3" role="region" aria-label={t('ask.answerFor', { q: ask.variables?.question ?? '' })}>
          <Asked question={ask.variables?.question ?? ''} />
          <Notice tone="danger" role="alert" className="mb-0" title={t('ask.failed')}>{errorText(failed)}</Notice>
        </div>
      ) : null}
      <div ref={end} />
      {/* the box stays in reach at the foot of a long conversation */}
      <div className={cn('grid gap-4', !fresh && 'sticky bottom-0 z-10 -mx-1 bg-paper/95 px-1 pt-2 pb-4 backdrop-blur-sm')}>
        {composer}
        {fresh ? (
          <div className="grid gap-2">
            <p className="px-1 text-caption font-medium text-faint">{t('ask.suggested')}</p>
            <div role="group" aria-label={t('ask.suggested')} className="flex flex-wrap gap-2">
              {SUGGESTED.map((k) => (
                <Button ai key={k} size="sm" className="h-auto min-h-8 whitespace-normal rounded-full py-1 text-left" disabled={!gate.canRun || ask.isPending} busy={ask.isPending && ask.variables?.question === t(`ask.q.${k}`)} busyLabel={t('common:busy.asking')} title={gate.reason} onClick={() => { setQ(t(`ask.q.${k}`)); run(t(`ask.q.${k}`)) }}>{t(`ask.q.${k}`)}</Button>
              ))}
            </div>
          </div>
        ) : null}
      </div>
    </div>
  )
}

/** The person's question, on the right as in any chat. */
function Asked({ question }: { question: string }) {
  const { t } = useTranslation('ai')
  return (
    <div className="flex justify-end">
      <p className="max-w-[85%] rounded-xl rounded-br-sm bg-selected px-3.5 py-2 text-sm text-ink [overflow-wrap:anywhere]"><span className="sr-only">{t('ask.you')} </span>{question}</p>
    </div>
  )
}

function Answer({ r }: { r: AskResult }) {
  const { t } = useTranslation('ai')
  const admin = useCan('admin') // the Memory tab is the admin's (S-AI-7)
  const cols: ColumnDef<{ href?: string; cells: string[] }>[] = (r.table?.columns ?? []).map((c, i) => ({
    id: `c${i}`, header: c, accessorFn: (row: { cells: string[] }) => row.cells[i] ?? '',
    cell: ({ row }: { row: { original: { href?: string; cells: string[] } } }) => (i === 0 && row.original.href ? <RowTitle to={row.original.href}>{row.original.cells[0]}</RowTitle> : row.original.cells[i]),
  }))
  const hooks = r.hooks ?? []
  // Only a stopped question means the AI was not asked; a stopped answer means it answered and the answer was held back. A tool result
  // a hook held back is not either: the AI answered without it (beta 0.1.0-beta.1 item 19).
  const stopped = (step: string) => hooks.some((h) => h.step === step && h.action !== 'mask')
  // no model and no hook: a safety limit stopped the question partway through (modules/ai keepStoppedTurn); its sentence is the answer
  const refused = stopped('question') ? 'refused' : stopped('answer') ? 'answerHeld' : !r.model ? 'limitStopped' : null
  const blocked = hooks.some((h) => h.action !== 'mask')
  return (
    <div className="grid gap-4" aria-label={t('ask.answerFor', { q: r.question })} role="region">
      <Asked question={r.question} />
      {refused ? (
        <Notice tone="warn" role="alert" className="mb-0" title={t(`ask.${refused}`)}>
          {r.answer.map((p, i) => <p key={i} className="text-ink">{p}</p>)}
        </Notice>
      ) : (
        <AiBlock citations={r.citations}>
          {r.answer.map((p, i) => <p key={i}>{p}</p>)}
        </AiBlock>
      )}
      {r.memories_suggested > 0 ? <p className="text-meta text-muted">{t('logs.suggested', { count: r.memories_suggested })} {admin ? <Link to="/settings/ai?tab=memory" className="link">{t('logs.suggestedLink')}</Link> : null}</p> : null}
      {hooks.length ? (
        <Card level={3} title={t('ask.hooksTitle')} className="text-sm">
          <ul aria-label={t('ask.hooksTitle')} className="grid gap-1.5">
            {hooks.map((h, i) => <li key={i} className="flex flex-wrap items-center gap-2"><Chip tone={h.action === 'block' ? 'danger' : h.action === 'mask' ? 'warn' : 'accent'}>{t(`harness.hooks.action.${h.action}`)}</Chip><span className="font-medium">{h.name}</span><span className="text-muted">{t(`ask.step.${h.step}`, { tool: h.tool ?? '' })}</span><span className="text-muted">{h.message}</span></li>)}
          </ul>
          {blocked ? <p className="mt-2 text-meta text-muted">{t('ask.hooksHint')} {admin ? <Link to="/settings/ai?tab=hooks" className="link">{t('ask.hooksLink')}</Link> : null}</p> : null}
        </Card>
      ) : null}
      {r.table ? (
        <div className="grid gap-2">
          <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
            <h3 className="text-sm font-semibold text-ink">{t('ask.tableTitle', { n: r.table.rows.length })}</h3>
            <p className="text-caption text-faint">{t('ask.tableNote')}</p>
          </div>
          <DataTable urlKey="ask-answer" caption={t('ask.tableCaption', { q: r.question })} data={r.table.rows} columns={cols} pageSize={20} search={r.table.rows.length > 20} />
        </div>
      ) : null}
      {/* how it was answered: the model, its tokens and the read-only tools it called, folded under the answer (internal detail) */}
      {refused === 'refused' && !r.model ? null : (
        <details className="group text-meta">
          <summary className="w-fit cursor-pointer list-none text-faint hover:text-ink [&::-webkit-details-marker]:hidden">
            <span className="inline-flex items-center gap-1"><ChevronRight aria-hidden className="size-3.5 transition-transform duration-(--motion-fast) group-open:rotate-90" />{t('ask.how')}</span>
          </summary>
          <div className="mt-2 grid gap-2 rounded-lg border border-rule bg-subtle px-3.5 py-3">
            {r.model ? <p className="flex flex-wrap gap-x-3 text-muted"><span>{t('common:ai.model', { model: `${r.model} (${r.profile})` })}</span>{r.tokens ? <span>{t('common:ai.tokens', { input: fmtNumber(r.tokens.input), output: fmtNumber(r.tokens.output) })}</span> : null}</p> : null}
            {refused === 'refused' ? null : (
              <div className="grid gap-1">
                <p className="font-medium text-ink">{t('ask.toolsTitle')} <span className="font-normal text-faint">{t('ask.toolsNote')}</span></p>
                <ul className="grid gap-1">
                  {r.tool_calls.map((c, i) => <li key={i} className="flex flex-wrap gap-x-2"><code className="font-mono text-meta text-ink">{c.tool}({c.args})</code><span className="text-muted">{t('ask.toolResult', { result: c.result })}</span></li>)}
                </ul>
              </div>
            )}
          </div>
        </details>
      )}
    </div>
  )
}
