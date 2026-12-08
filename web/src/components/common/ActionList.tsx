import type { ReactNode } from 'react'
import { Link } from 'react-router'
import { ChevronRight, type LucideIcon } from 'lucide-react'
import { cn } from '@/lib/utils'

// The queue of things that wait for a person (Home's "Waiting for you"): one hairline frame, one row per kind of work, each row its
// icon, the count in figures, what it is in words, a short note on the right (the urgent part, in its tone) and, when the row leads
// to the list that holds the work, the whole row is the link.

/** The frame of the queue. */
export function ActionList({ label, children, className }: { label: string; children: ReactNode; className?: string }) {
  return <ul aria-label={label} className={cn('overflow-hidden rounded-lg border border-rule bg-surface [&>li+li]:border-t [&>li+li]:border-rule', className)}>{children}</ul>
}

const NOTE = { danger: 'text-danger', warn: 'text-warn', ok: 'text-ok', muted: 'text-faint' } as const

/** One kind of work: `count` (tabular, never cut) then `children` (the words), `note` on the right, `sub` a quiet second line.
 *  `to` makes the row the link to its list; `noteTo` gives the note its own target (the urgent part of the list), and then the words
 *  and the note are two links side by side. */
export function ActionItem({ icon: I, count, children, note, tone, sub, to, noteTo, title, testId }: {
  icon: LucideIcon; count?: number; children: ReactNode; note?: ReactNode; tone?: keyof typeof NOTE; sub?: ReactNode; to?: string; noteTo?: string
  /** The row's longer explanation, on hover (the row itself stays one line). */
  title?: string; testId?: string
}) {
  const words = <>{count !== undefined ? <><b className="font-semibold tabular-nums">{count.toLocaleString('en-US')}</b>{' '}</> : null}{children}</>
  const split = !!to && !!noteTo
  const body = (
    <>
      <I aria-hidden strokeWidth={1.9} className={cn('mt-0.5 size-4 shrink-0 self-start', tone === 'danger' ? 'text-danger' : tone === 'warn' ? 'text-warn' : 'text-faint')} />
      <span className="grid min-w-0 flex-1 gap-0.5">
        <span className="flex min-w-0 flex-wrap items-baseline justify-between gap-x-3 gap-y-0.5">
          {split ? <Link to={to} className="min-w-0 text-ink no-underline hover:underline">{words}</Link> : <span className="min-w-0 text-ink">{words}</span>}
          {note && split ? <Link to={noteTo} className={cn('text-meta font-medium tabular-nums no-underline hover:underline', NOTE[tone ?? 'muted'])}>{note}</Link>
            : note ? <span className={cn('text-meta font-medium tabular-nums', NOTE[tone ?? 'muted'])}>{note}</span> : null}
        </span>
        {sub ? <span className="text-meta text-faint">{sub}</span> : null}
      </span>
      {to && !split ? <ChevronRight aria-hidden className="mt-0.5 size-3.5 shrink-0 self-start text-faint transition-transform group-hover:translate-x-0.5" /> : null}
    </>
  )
  const row = 'flex items-center gap-2.5 px-3.5 py-2.5 text-sm'
  return (
    <li data-testid={testId}>
      {to && !split ? <Link to={to} title={title} className={cn(row, 'group no-underline transition-colors duration-75 hover:bg-sunken focus-visible:-outline-offset-2')}>{body}</Link> : <div title={title} className={row}>{body}</div>}
    </li>
  )
}
