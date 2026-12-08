import { cn } from '@/lib/utils'
import { TAG_BASE, TAG_TONE } from './Tag'

/**
 * The generic chip: four tones with a fixed meaning, always with words (docs/UI.md §7). A status, a severity, how a match is
 * verified and how a finding was handled are not chips of their own: they come from components/common/status.
 */
export type Tone = 'danger' | 'warn' | 'ok' | 'off' | 'accent'

// One shape for every chip (the Tag of the system): the tones map onto its tones; `off` is the neutral outline.
const soft: Record<Tone, string> = { danger: TAG_TONE.danger, warn: TAG_TONE.warn, ok: TAG_TONE.ok, off: TAG_TONE.neutral, accent: TAG_TONE.accent }
// docs/UI.md §7: the shapes the types allow; the status badges draw their own.
const SOLID_DANGER = 'bg-exploited-deep text-on-exploited'
const DASHED_WARN = 'border border-dashed border-warn/70 bg-warn-soft/60 text-warn'

type ChipBase = { children: React.ReactNode; className?: string; title?: string }
export type ChipProps = ChipBase & ({ tone: 'danger'; shape?: 'soft' | 'solid' } | { tone: 'warn'; shape?: 'soft' | 'dashed' } | { tone: 'ok' | 'off' | 'accent'; shape?: 'soft' })

export function Chip({ tone, shape = 'soft', children, className, title }: ChipProps) {
  const look = shape === 'solid' ? SOLID_DANGER : shape === 'dashed' ? DASHED_WARN : soft[tone]
  return (
    <span title={title} className={cn(TAG_BASE, look, className)}>
      {shape === 'solid' ? <span aria-hidden className="size-1.5 rounded-full bg-current" /> : null}
      {children}
    </span>
  )
}
