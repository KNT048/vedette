import type { ReactNode } from 'react'
import { cn } from '@/lib/utils'

/** The tones of a state: `ok` working, `warn` needs a person, `danger` broken, `accent` new or in progress, `off` off or none. */
export type StateTone = 'ok' | 'warn' | 'danger' | 'accent' | 'off'

const DOT: Record<StateTone, string> = {
  ok: 'bg-ok-vivid',
  warn: 'bg-warn-vivid',
  danger: 'bg-exploited',
  accent: 'bg-accent-vivid',
  off: 'bg-transparent ring-1 ring-inset ring-faint',
}
const TEXT: Record<StateTone, string> = { ok: 'text-ink', warn: 'text-warn', danger: 'text-danger', accent: 'text-ink', off: 'text-muted' }

/**
 * The state of a thing as a dot and its words, with no box around it: a sensor that is watching, an incident that is new, a source
 * that went silent. It is the quiet form beside a row's title; a filled tag stays for severity and the exploited marker. `pulse`
 * marks a state that is changing now (starting, stopping). The words are always there: the colour is never the only signal.
 */
export function StateDot({ tone, pulse = false, title, className, children }: { tone: StateTone; pulse?: boolean; title?: string; className?: string; children: ReactNode }) {
  return (
    <span title={title} className={cn('inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap text-meta font-medium', TEXT[tone], className)}>
      <i aria-hidden className={cn('size-1.75 shrink-0 rounded-full', DOT[tone], pulse && 'animate-pulse')} />
      {children}
    </span>
  )
}
