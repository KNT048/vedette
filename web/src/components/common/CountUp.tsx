import type { CSSProperties, ReactNode } from 'react'
import { cn } from '@/lib/utils'

/**
 * A whole number that counts to its new value when it changes in place (a KPI after a refetch, a stat after a filter): the browser
 * interpolates it in CSS (the count-up utility of index.css), so no frame is scripted. It shows as it is on the first paint and under
 * reduced motion. The element's text is the final value, so a screen reader, a search and a test read the number, never a step.
 */
export function CountUp({ value, className }: { value: number; className?: string }) {
  return (
    <span className={cn('count-up tabular-nums', className)} style={{ '--num': Math.round(value) } as CSSProperties}>
      <span className="sr-only">{value}</span>
    </span>
  )
}

/** A KPI or stat figure: a whole number counts (CountUp), anything else (a formatted string, a range) is drawn as it is. */
export function Figure({ value }: { value: ReactNode }) {
  return typeof value === 'number' && Number.isInteger(value) && Math.abs(value) < 1e9 ? <CountUp value={value} /> : <>{value}</>
}
