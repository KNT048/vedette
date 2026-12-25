import { ChevronRight } from 'lucide-react'
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { Suspense } from 'react'
import { Card } from '@/components/common/Card'
import { Notice } from '@/components/common/PageHeader'
import { RowTitle } from '@/components/common/ListParts'
import { DataTable, type ColumnDef } from '@/components/common/DataTable'
import { Chip } from '@/components/common/StatusChip'
import { fmtNumber } from '@/lib/format'
import { useCan } from '@/lib/session'
import { cn } from '@/lib/utils'
import { AskActions, AskApplied } from './AskActions'
import { AskCommandBlock } from './AskCommandBlock'
import type { AskHookHit, AskResult } from './types'

/** A first paragraph up to this long is a conclusion that can stand out; a longer one reads as ordinary text. */
const LEAD_MAX = 200

/** A paragraph's text with `words in backticks` shown as code. Everything stays text. */
function Inline({ text }: { text: string }) {
  return <>{text.split(/`([^`\n]+)`/).map((part, i) => (i % 2 ? <code key={i} className="rounded-sm bg-sunken px-1 font-mono text-meta">{part}</code> : part))}</>
}

const BULLET = '• '

/** The paragraphs of an answer; lines the box marks as a list are one list. The first paragraph is the conclusion. */
function Prose({ lines }: { lines: string[] }) {
  const blocks: (string | string[])[] = []
  for (const line of lines) {
    const last = blocks[blocks.length - 1]
    if (!line.startsWith(BULLET)) blocks.push(line)
    else if (Array.isArray(last)) last.push(line.slice(BULLET.length))
    else blocks.push([line.slice(BULLET.length)])
  }
  return (
    <>
      {blocks.map((b, i) => (Array.isArray(b)
        ? <ul key={i} className="grid list-disc gap-1 pl-5">{b.map((item, j) => <li key={j}><Inline text={item} /></li>)}</ul>
        : <p key={i} className={cn(i === 0 && b.length <= LEAD_MAX && 'text-base font-medium')}><Inline text={b} /></p>))}
    </>
  )
}

/** The person's question, on the right as in any chat. */
export function Asked({ question }: { question: string }) {
  const { t } = useTranslation('ai')
  return (
    <div className="flex justify-end">
      <h2 className="max-w-[85%] rounded-xl rounded-br-sm bg-selected px-3.5 py-2 text-sm font-normal text-ink [overflow-wrap:anywhere]"><span className="sr-only">{t('ask.you')} </span>{question}</h2>
    </div>
  )
}

function Hooks({ hooks }: { hooks: AskHookHit[] }) {
  const { t } = useTranslation('ai')
  return (
    <ul aria-label={t('ask.hooksTitle')} className="grid gap-1.5">
      {hooks.map((h, i) => <li key={i} className="flex flex-wrap items-center gap-2"><Chip tone={h.action === 'block' ? 'danger' : h.action === 'mask' ? 'warn' : 'accent'}>{t(`harness.hooks.action.${h.action}`)}</Chip><span className="font-medium">{h.name}</span><span className="text-muted">{t(`ask.step.${h.step}`, { tool: h.tool ?? '' })}</span><span className="text-muted">{h.message}</span></li>)}
    </ul>
  )
}

export function Answer({ r }: { r: AskResult }) {
  const { t } = useTranslation('ai')
  const admin = useCan('admin') // the Memory tab is the admin's (S-AI-7)
  const cols: ColumnDef<{ href?: string; cells: string[] }>[] = (r.table?.columns ?? []).map((c, i) => ({
    id: `c${i}`, header: c, accessorFn: (row: { cells: string[] }) => row.cells[i] ?? '',
    cell: ({ row }: { row: { original: { href?: string; cells: string[] } } }) => (i === 0 && row.original.href ? <RowTitle to={row.original.href}>{row.original.cells[0]}</RowTitle> : row.original.cells[i]),
  }))
  const hooks = r.hooks ?? []
  const commands = r.commands ?? []
  // a block for a device already offers its check: the same one is not offered twice
  const actions = (r.actions ?? []).filter((a) => !(a.kind === 'check_device' && commands.some((c) => c.device?.id === a.id)))
  // Only a stopped question means the AI was not asked; a stopped answer means it answered and the answer was held back. A tool result
  // a hook held back is not either: the AI answered without it (beta 0.1.0-beta.1 item 19).
  const stopped = (step: string) => hooks.some((h) => h.step === step && h.action !== 'mask')
  // no model and no hook: a safety limit stopped the question partway through (modules/ai keepStoppedTurn); its sentence is the answer
  const refused = stopped('question') ? 'refused' : stopped('answer') ? 'answerHeld' : !r.model ? 'limitStopped' : null
  // a hook that only masked text is part of how it was answered; anything held back is said in the answer itself
  const blocked = hooks.some((h) => h.action !== 'mask')
  const masked = blocked ? [] : hooks
  const fold = !(refused === 'refused' && !r.model && !masked.length)
  // an answer with commands is about running them: the rows it was read from go with how it was answered
  const table = r.table ? (
    <div className="grid min-w-0 grid-cols-[minmax(0,1fr)] gap-2">
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <h3 className="text-sm font-semibold text-ink">{t('ask.tableTitle', { n: r.table.rows.length })}</h3>
        <p className="text-caption text-faint">{t('ask.tableNote')}</p>
      </div>
      <DataTable urlKey="ask-answer" caption={t('ask.tableCaption', { q: r.question })} data={r.table.rows} columns={cols} pageSize={20} search={r.table.rows.length > 20} />
    </div>
  ) : null
  return (
    <div className="grid min-w-0 grid-cols-[minmax(0,1fr)] gap-4" aria-label={t('ask.answerFor', { q: r.question })} role="region">
      <Asked question={r.question} />
      {refused ? (
        <Notice tone="warn" role="alert" className="mb-0" title={t(`ask.${refused}`)}>
          {r.answer.map((p, i) => <p key={i} className="text-ink"><Inline text={p} /></p>)}
        </Notice>
      ) : (
        <div className="grid gap-3 text-sm leading-relaxed text-ink [overflow-wrap:anywhere]" data-ai="true">
          <Prose lines={r.answer} />
        </div>
      )}
      {/* their words from other parts of the app load on first use: only this part waits for them */}
      <Suspense fallback={null}>
        {commands.map((c, i) => (
          <div key={`${i}:${c.title}`} className="grid min-w-0 gap-1.5">
            <AskCommandBlock command={c} />
            {c.device ? <AskApplied device={c.device} /> : null}
          </div>
        ))}
        {actions.length ? <AskActions actions={actions} /> : null}
      </Suspense>
      {commands.length ? null : table}
      {blocked ? (
        <Card level={3} title={t('ask.hooksTitle')} className="text-sm">
          <Hooks hooks={hooks} />
          <p className="mt-2 text-meta text-muted">{t('ask.hooksHint')} {admin ? <Link to="/settings/ai?tab=hooks" className="link">{t('ask.hooksLink')}</Link> : null}</p>
        </Card>
      ) : null}
      <div className="grid gap-1 text-caption text-faint">
        {refused ? null : <p>{t('common:ai.label')}{r.citations.length ? null : <span className="text-warn"> · {t('common:ai.noSources')}</span>}</p>}
        {fold ? (
          <details className="group">
            <summary className="w-fit cursor-pointer list-none hover:text-ink [&::-webkit-details-marker]:hidden">
              <span className="inline-flex items-center gap-1"><ChevronRight aria-hidden className="size-3.5 transition-transform duration-(--motion-fast) group-open:rotate-90" />{t('ask.how')}</span>
            </summary>
            <div className="mt-2 grid gap-2.5 rounded-lg border border-rule bg-subtle px-3.5 py-3 text-meta [overflow-wrap:anywhere]">
              {r.model ? <p className="flex flex-wrap gap-x-3 text-muted"><span>{t('common:ai.model', { model: `${r.model} (${r.profile})` })}</span>{r.tokens ? <span>{t('common:ai.tokens', { input: fmtNumber(r.tokens.input), output: fmtNumber(r.tokens.output) })}</span> : null}</p> : null}
              {r.citations.length ? (
                <p className="text-muted">{t('common:ai.sources')}{' '}
                  {r.citations.map((c, i) => <span key={`${c.url ?? c.title}-${i}`}>{i > 0 ? ', ' : ''}{c.url ? <a className="underline" href={c.url} target="_blank" rel="noopener noreferrer">{c.title}</a> : c.title}</span>)}
                </p>
              ) : null}
              {refused === 'refused' ? null : (
                <div className="grid gap-1">
                  <p className="font-medium text-ink">{t('ask.toolsTitle')} <span className="font-normal text-faint">{t('ask.toolsNote')}</span></p>
                  <ul className="grid gap-1">
                    {r.tool_calls.map((c, i) => <li key={i} className="flex flex-wrap gap-x-2"><code className="font-mono text-meta text-ink">{c.tool}({c.args})</code><span className="text-muted">{t('ask.toolResult', { result: c.result })}</span></li>)}
                  </ul>
                </div>
              )}
              {commands.length ? table : null}
              {masked.length ? <div className="grid gap-1"><p className="font-medium text-ink">{t('ask.hooksTitle')}</p><Hooks hooks={masked} /></div> : null}
              {r.memories_suggested > 0 ? <p className="text-muted">{t('ask.suggestedMemory', { count: r.memories_suggested })} {admin ? <Link to="/settings/ai?tab=memory" className="link">{t('ask.suggestedMemoryLink')}</Link> : null}</p> : null}
            </div>
          </details>
        ) : null}
      </div>
    </div>
  )
}
