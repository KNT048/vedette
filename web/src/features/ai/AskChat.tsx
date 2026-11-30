import { useEffect, useRef, useState } from 'react'
import { Trash2 } from 'lucide-react'
import { Link, useSearchParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Card } from '@/components/common/Card'
import { Notice, Section } from '@/components/common/PageHeader'
import { AiBlock } from '@/components/common/AiBlock'
import { DataTable, type ColumnDef } from '@/components/common/DataTable'
import { EmptyState, ModuleOff, QueryState } from '@/components/common/States'
import { Chip } from '@/components/common/StatusChip'
import { BusyNote } from '@/components/common/BusyNote'
import { Button } from '@/components/ui/button'
import { Dialog, DialogClose, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { Field, Input } from '@/components/ui/input'
import { ApiError } from '@/lib/api'
import { fmtDateTime } from '@/lib/format'
import { useCan } from '@/lib/session'
import { useAsk, useConversation, useConversations, useDeleteConversation } from './api'
import { ActionError, ToSettings, useAiGate } from './parts'
import type { AskResult, Conversation } from './types'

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
  if (gate.state === 'off') return <Section title={t('ask.title')}><ModuleOff module="ai" /></Section>
  return (
    <Section title={t('ask.title')} description={t('ask.description')} info={t('ask.descriptionInfo')} stories={['S-AI-5']}>
      {gate.state === 'unconfigured' || gate.state === 'unassigned' ? (
        <EmptyState title={t(`gate.${gate.text}`)} info={t(`gate.${gate.text}Info`, { defaultValue: '' }) || undefined}>{t(`gate.${gate.text}Body`)} <ToSettings state={gate.text} job="ask-my-data" /></EmptyState>
      ) : (
        <div className="grid grid-cols-[minmax(0,1fr)] gap-4 lg:grid-cols-[16rem_minmax(0,1fr)] lg:gap-6">
          <Conversations open={open} select={select} enabled={gate.state !== 'loading'} />
          <Thread id={open} select={select} q={q} setQ={setQ} />
        </div>
      )}
    </Section>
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
    <nav aria-label={t('chat.listLabel')} className="grid content-start gap-3 lg:sticky lg:top-4 lg:max-h-[calc(100vh-8rem)] lg:overflow-y-auto">
      <Button variant={open ? 'secondary' : 'primary'} onClick={() => select(null)} aria-current={open ? undefined : 'page'}>{t('chat.new')}</Button>
      {items.length > 5 ? (
        <Field label={t('chat.filter')} htmlFor="ai-chat-filter">
          <Input id="ai-chat-filter" type="search" value={filter} onChange={(e) => setFilter(e.target.value)} />
        </Field>
      ) : null}
      <QueryState query={list}>
        {() => items.length === 0 ? <p className="text-meta text-muted">{t('chat.none')}</p>
          : rows.length === 0 ? <p className="text-meta text-muted">{t('chat.noMatch', { q: filter.trim() })}</p> : (
            <ul className="grid max-h-64 gap-1 overflow-y-auto lg:max-h-none lg:overflow-visible">{/* a phone: the thread stays near the top */}
              {rows.map((c) => (
                <li key={c.id} className={`group flex items-start gap-1 rounded-md ${c.id === open ? 'bg-sunken' : 'hover:bg-sunken'}`}>
                  <button type="button" onClick={() => select(c.id)} aria-current={c.id === open ? 'page' : undefined} className="grid min-w-0 flex-1 gap-0.5 px-2 py-1.5 text-left">
                    <span className="truncate text-sm font-medium" title={c.title}>{c.title}</span>
                    <span className="text-caption text-muted">{t('chat.meta', { count: c.turns, time: fmtDateTime(c.updated_at) })}</span>
                  </button>
                  {/* An icon, so the title keeps the width; shown on hover or focus where a pointer can hover, always on touch screens */}
                  {canAsk ? <Button size="icon" variant="ghost" className="shrink-0 text-muted hover:text-danger [@media(hover:hover)]:opacity-0 [@media(hover:hover)]:group-hover:opacity-100 [@media(hover:hover)]:focus-visible:opacity-100" aria-label={t('chat.removeNamed', { title: c.title })} title={t('chat.remove')} onClick={() => setDel(c)}><Trash2 aria-hidden className="size-4" /></Button> : null}
                </li>
              ))}
            </ul>
          )}
      </QueryState>
      <p className="text-caption text-muted">{t('chat.kept', { n: 50 })}</p>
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

/** One conversation: its turns, oldest first, then the question box. A new conversation starts with the suggested questions. */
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
  const end = useRef<HTMLDivElement>(null)
  useEffect(() => { if (shown.length > 1 || pending) end.current?.scrollIntoView({ block: 'nearest', behavior: 'smooth' }) }, [shown.length, pending])

  function run(text: string) {
    if (text.trim().length < 3 || text.length > ASK_MAX || full) return
    ask.mutate({ question: text, ...(id ? { conversation_id: id } : {}) }, {
      onSuccess: (r) => { setQ(''); if (!id) select(r.conversation_id) },
    })
  }

  if (gone) return <EmptyState title={t('chat.gone')} action={<Button variant="primary" onClick={() => select(null)}>{t('chat.new')}</Button>}>{t('chat.goneBody')}</EmptyState>
  return (
    <div className="grid grid-cols-[minmax(0,1fr)] content-start gap-4">
      {id && conv.isPending ? <QueryState query={conv}>{() => null}</QueryState> : null}
      {shown.length ? (
        <ol aria-label={t('chat.threadLabel', { title: conv.data?.title ?? shown[0]!.question })} className="grid gap-6">
          {shown.map((r) => <li key={r.id} className="grid gap-2 border-b border-rule pb-6 last:border-0 last:pb-0"><Answer r={r} /></li>)}
        </ol>
      ) : !id && !pending && !failed ? <p className="text-sm text-muted">{t('chat.start')}</p> : null}
      {pending ? <p className="text-sm"><span className="text-muted">{t('ask.you')}</span> {ask.variables?.question}</p> : null}
      {/* A question can take up to two minutes (modules/ai askDefaultTimeout); say so while it runs */}
      <BusyNote busy={pending}>{t('ask.working')}</BusyNote>
      {failed ? (
        <div className="grid gap-2" role="region" aria-label={t('ask.answerFor', { q: ask.variables?.question ?? '' })}>
          <p className="text-sm"><span className="text-muted">{t('ask.you')}</span> {ask.variables?.question}</p>
          <p className="text-sm font-medium">{t('ask.failed')}</p>
          <ActionError error={failed} />
        </div>
      ) : null}
      <div ref={end} />
      {full ? <Notice tone="accent" className="mb-0" title={t('chat.full', { n: ASK_TURNS })} actions={<Button size="sm" variant="primary" onClick={() => select(null)}>{t('chat.new')}</Button>}>{t('chat.fullBody')}</Notice> : (
        <form className="grid grid-cols-[minmax(0,1fr)] gap-3" onSubmit={(e) => { e.preventDefault(); run(q) }}>
          <Field label={id ? t('chat.followLabel') : t('ask.label')} htmlFor="ai-q" hint={id ? t('chat.followHint') : t('ask.hint')} info={id ? t('chat.followInfo') : t('ask.hintInfo')} error={long ? t('ask.tooLong', { max: ASK_MAX, n: q.length }) : undefined}>
            <div className="flex flex-wrap gap-2">
              <Input id="ai-q" className="min-w-0 flex-1 basis-72" value={q} onChange={(e) => setQ(e.target.value)} maxLength={ASK_MAX} placeholder={id ? t('chat.followPlaceholder') : t('ask.placeholder')} disabled={!gate.canRun} aria-invalid={long ? true : undefined} aria-describedby={long ? 'ai-q-error' : q.length >= ASK_MAX * 0.8 ? 'ai-q-hint ai-q-count' : 'ai-q-hint'} />
              <Button ai type="submit" variant="primary" disabled={!gate.canRun || q.trim().length < 3 || long} busy={ask.isPending} busyLabel={t('common:busy.asking')} title={gate.reason}>{t('ask.submit')}</Button>
            </div>
          </Field>
          {q.length >= ASK_MAX * 0.8 && !long ? <p id="ai-q-count" className="-mt-2 text-caption text-muted">{t('ask.count', { n: q.length, max: ASK_MAX })}</p> : null}
          {id ? null : (
            /* A new conversation: the suggestions, folded to one line so the page starts with the question box. */
            <details className="group text-meta">
              <summary className="w-fit cursor-pointer text-muted hover:text-ink">{t('ask.suggested')}</summary>
              <div role="group" aria-label={t('ask.suggested')} className="mt-2 flex flex-wrap items-center gap-2">
                {SUGGESTED.map((k) => (
                  <Button ai key={k} size="sm" className="h-auto min-h-8 whitespace-normal py-1 text-left" disabled={!gate.canRun || ask.isPending} busy={ask.isPending && ask.variables?.question === t(`ask.q.${k}`)} busyLabel={t('common:busy.asking')} title={gate.reason} onClick={() => { setQ(t(`ask.q.${k}`)); run(t(`ask.q.${k}`)) }}>{t(`ask.q.${k}`)}</Button>
                ))}
              </div>
            </details>
          )}
        </form>
      )}
    </div>
  )
}

function Answer({ r }: { r: AskResult }) {
  const { t } = useTranslation('ai')
  const admin = useCan('admin') // the Memory tab is the administrator's (S-AI-7)
  const cols: ColumnDef<{ href?: string; cells: string[] }>[] = (r.table?.columns ?? []).map((c, i) => ({
    id: `c${i}`, header: c, accessorFn: (row: { cells: string[] }) => row.cells[i] ?? '',
    cell: ({ row }: { row: { original: { href?: string; cells: string[] } } }) => (i === 0 && row.original.href ? <Link to={row.original.href} className="text-accent underline-offset-4 hover:underline">{row.original.cells[0]}</Link> : row.original.cells[i]),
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
      <p className="text-sm"><span className="text-muted">{t('ask.you')}</span> {r.question}</p>
      {refused ? (
        <Notice tone="warn" role="alert" className="mb-0" title={t(`ask.${refused}`)}>
          {r.answer.map((p, i) => <p key={i} className="text-ink">{p}</p>)}
        </Notice>
      ) : (
        <AiBlock model={`${r.model} (${r.profile})`} tokens={r.tokens} citations={r.citations}>
          {r.answer.map((p, i) => <p key={i}>{p}</p>)}
        </AiBlock>
      )}
      {r.memories_suggested > 0 ? <p className="text-meta">{t('logs.suggested', { count: r.memories_suggested })} {admin ? <Link to="/settings/ai?tab=memory" className="text-accent underline underline-offset-4">{t('logs.suggestedLink')}</Link> : null}</p> : null}
      {hooks.length ? (
        <Card level={3} title={t('ask.hooksTitle')} className="text-sm">
          <ul aria-label={t('ask.hooksTitle')} className="grid gap-1.5">
            {hooks.map((h, i) => <li key={i} className="flex flex-wrap items-center gap-2"><Chip tone={h.action === 'block' ? 'danger' : h.action === 'mask' ? 'warn' : 'accent'}>{t(`harness.hooks.action.${h.action}`)}</Chip><span className="font-medium">{h.name}</span><span className="text-muted">{t(`ask.step.${h.step}`, { tool: h.tool ?? '' })}</span><span className="text-muted">{h.message}</span></li>)}
          </ul>
          {blocked ? <p className="mt-2 text-meta text-muted">{t('ask.hooksHint')} {admin ? <Link to="/settings/ai?tab=hooks" className="text-accent underline underline-offset-4">{t('ask.hooksLink')}</Link> : null}</p> : null}
        </Card>
      ) : null}
      {r.table ? (
        <div>
          <h3 className="mb-1 text-sm font-medium">{t('ask.tableTitle', { n: r.table.rows.length })}</h3>
          <p className="mb-2 text-meta text-muted">{t('ask.tableNote')}</p>
          <DataTable urlKey="ask-answer" caption={t('ask.tableCaption', { q: r.question })} data={r.table.rows} columns={cols} pageSize={20} />
        </div>
      ) : null}
      {refused === 'refused' ? null : <Card level={3} title={t('ask.toolsTitle')}>
        <p className="mb-2 text-meta text-muted">{t('ask.toolsNote')}</p>
        <ul className="grid gap-1 text-meta">
          {r.tool_calls.map((c, i) => <li key={i} className="flex flex-wrap gap-x-2"><code className="font-mono text-meta">{c.tool}({c.args})</code><span className="text-muted">{t('ask.toolResult', { result: c.result })}</span></li>)}
        </ul>
      </Card>}
    </div>
  )
}
