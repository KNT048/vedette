import { useEffect, useState, type ReactNode } from 'react'
import { cn } from '@/lib/utils'

/** True once `busy` has lasted `ms`; false again at once. A quick answer never flickers. */
export function useLate(busy: boolean, ms = 250): boolean {
  const [late, setLate] = useState(false)
  useEffect(() => {
    if (!busy) return undefined
    const id = window.setTimeout(() => setLate(true), ms)
    return () => { window.clearTimeout(id); setLate(false) }
  }, [busy, ms])
  return busy && late
}

/** A list that still shows its earlier answer while a new filter's is read: past a moment it dims under a thin moving line, so the
 *  person knows the rows are not yet what they asked for. */
export function Settling({ busy, children }: { busy: boolean; children: ReactNode }) {
  const late = useLate(busy)
  return (
    <div className="relative min-w-0" aria-busy={busy || undefined}>
      {late ? <div aria-hidden className="settling-bar" /> : null}
      <div className={cn('transition-opacity duration-(--motion-base)', late && 'opacity-55')}>{children}</div>
    </div>
  )
}
