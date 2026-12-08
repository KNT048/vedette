// The report's bar list, drawn with the theme tokens (no chart library): they print on A4 in colour and stay readable without
// colour, because each bar sits next to its words and number.
import type { ReactNode } from 'react'
import { fmtNumber } from '@/lib/format'
import { cn } from '@/lib/utils'

/** One labelled bar per row, largest first: what it counts, its number, and the bar under them. */
export function BarList({ rows, label }: { rows: { key: string; label: ReactNode; n: number; bar: string }[]; label: string }) {
  const max = Math.max(1, ...rows.map((r) => r.n))
  return (
    <ul aria-label={label} className="grid gap-3">
      {rows.map((r) => (
        <li key={r.key} className="grid gap-1.5">
          <span className="flex items-baseline justify-between gap-3 text-meta"><span className="min-w-0 text-muted">{r.label}</span><span className="font-semibold text-ink tabular-nums">{fmtNumber(r.n)}</span></span>
          <span aria-hidden className="h-1.5 overflow-hidden rounded-full bg-sunken">
            <span className={cn('block h-full rounded-full', r.bar)} style={{ width: `${(r.n / max) * 100}%` }} />
          </span>
        </li>
      ))}
    </ul>
  )
}
