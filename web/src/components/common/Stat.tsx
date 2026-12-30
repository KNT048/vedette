import type { ReactNode } from 'react'
import { cn } from '@/lib/utils'
import { Figure } from './CountUp'

// The stat block: figures that answer a page's question, in one surface split by hairlines (not a row of separate cards). A block
// holds its label, the figure in the display size, an optional trend (a Sparkline and the change), and below it the distribution
// that explains the figure (DistributionBar with its Legend) or a Meter.

/** The surface of a few stat blocks side by side; `columns` is the grid of the caller ("1.7fr 1fr 1fr" gives the lead block room). In a
 *  page area narrower than 42rem (Settings beside its menu) they stand one under the other, as on a phone. */
export function StatGroup({ label, className, children }: { label: string; className?: string; children: ReactNode }) {
  return (
    <section aria-label={label}
      className={cn('grid grid-cols-1 overflow-hidden rounded-lg border border-rule bg-surface md:auto-cols-fr md:grid-flow-col [&>*+*]:border-t [&>*+*]:border-rule md:[&>*+*]:border-t-0 md:[&>*+*]:border-l',
        '@max-2xl/page:grid-flow-row @max-2xl/page:[&>*+*]:border-t @max-2xl/page:[&>*+*]:border-l-0', className)}>
      {children}
    </section>
  )
}

/** One stat: what it counts, the figure (with a quiet unit: "7 of 32 devices"), an optional trend on the right, and its detail. Without
 *  `value` the block is its label and its detail only (a distribution whose parts carry the counts). */
export function Stat({ label, value, unit, trend, foot, tone, className, children }: {
  label: string; value?: ReactNode; unit?: ReactNode; trend?: ReactNode; foot?: ReactNode; tone?: 'danger' | 'ok'; className?: string; children?: ReactNode
}) {
  return (
    <div className={cn('flex min-w-0 flex-col gap-3 px-5 py-4.5', className)}>
      <div className="flex items-start justify-between gap-4">
        <div className="min-w-0">
          <p className="text-meta font-medium text-muted">{label}</p>
          {value !== undefined ? (
            <p className={cn('mt-1 flex items-baseline gap-1.5 text-display font-semibold tabular-nums', tone === 'danger' && 'text-danger', tone === 'ok' && 'text-ok')}>
              <Figure value={value} />{unit ? <small className="text-sm font-normal tracking-normal text-faint">{unit}</small> : null}
            </p>
          ) : null}
        </div>
        {trend ? <div className="flex shrink-0 flex-col items-end gap-0.5 text-caption text-faint tabular-nums">{trend}</div> : null}
      </div>
      {children}
      {foot ? <p className="mt-auto text-meta text-faint">{foot}</p> : null}
    </div>
  )
}

/** A part of a distribution: its words, its count and its colour (a token class: bg-sev-high, bg-exploited, bg-heat-3…). */
export type Part = { key: string; label: string; value: number; tone: string }

/** A 100% stacked bar: a distribution, never a single value. Named for a screen reader with every part in words. */
export function DistributionBar({ parts, label, className }: { parts: Part[]; label: string; className?: string }) {
  const total = parts.reduce((a, p) => a + p.value, 0)
  return (
    <div role="img" aria-label={`${label}: ${parts.map((p) => `${p.value} ${p.label}`).join(', ')}`} className={cn('flex h-2 gap-0.5 overflow-hidden rounded-full bg-sunken', className)}>
      {total === 0 ? null : parts.filter((p) => p.value > 0).map((p) => (
        <i key={p.key} title={`${p.label}: ${p.value}`} className={cn('h-full min-w-1', p.tone)} style={{ flexGrow: p.value }} />
      ))}
    </div>
  )
}

/** The key of a DistributionBar: a swatch, the words and the count of each part. `onPick` makes each part a filter of the list it
 *  counts; `grid` sets them in two columns with the counts aligned. A part at zero is dimmed, not dropped, in a grid. */
// A grid legend keeps two columns only while each one holds a label and a four-digit count (7rem); a narrower tile (four tiles in a
// row on a laptop) gets one column, so a number never runs into the next label.
export function Legend({ parts, onPick, grid = false, hot }: { parts: Part[]; onPick?: (key: string) => void; grid?: boolean; hot?: (key: string) => boolean }) {
  return (
    <ul className={cn(grid ? 'grid grid-cols-[repeat(auto-fit,minmax(min(100%,7rem),1fr))] gap-x-4 gap-y-0.5' : 'flex flex-wrap gap-x-4.5 gap-y-1')}>
      {parts.map((p) => {
        const inner = (
          <>
            <i aria-hidden className={cn('size-2 shrink-0 rounded-xs', p.tone)} />
            <span className={cn(hot?.(p.key) && 'text-danger')}>{p.label}</span>
            <b className={cn('font-semibold tabular-nums', grid && 'ml-auto', hot?.(p.key) ? 'text-danger' : 'text-ink')}>{p.value.toLocaleString('en-US')}</b>
          </>
        )
        // full width only in the grid (the count sits at the column's end); a wrapped legend's item is as wide as its words, so a
        // pick button's negative margin never squeezes its own text
        const row = cn('inline-flex h-6 items-center gap-1.75 whitespace-nowrap text-meta text-muted', grid && 'w-full')
        return (
          <li key={p.key} className={cn(grid && p.value === 0 && 'opacity-50')}>
            {onPick && p.value > 0 ? <button type="button" onClick={() => onPick(p.key)} className={cn(row, '-mx-1.5 rounded-sm px-1.5 hover:bg-sunken hover:text-ink')}>{inner}</button>
              : <span className={row}>{inner}</span>}
          </li>
        )
      })}
    </ul>
  )
}

/** A single share of a whole ("7 of 32 devices"), as a bar. Decorative: the figure beside it says it. */
export function Meter({ value, max, className }: { value: number; max: number; className?: string }) {
  return (
    <span aria-hidden className={cn('block h-2 overflow-hidden rounded-full bg-sunken', className)}>
      <i className="block h-full rounded-full bg-accent-vivid" style={{ width: `${Math.min(100, (value / Math.max(max, 1)) * 100)}%` }} />
    </span>
  )
}
