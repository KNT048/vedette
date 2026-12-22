import { useEffect, useState, type ComponentProps } from 'react'
import { cn } from '@/lib/utils'
import { motionMs } from './slide'

/**
 * The one way a part of a page opens and closes (a row's detail, "Details", a menu group; docs/UI.md, Motion): it is pulled down to
 * its height and fades in over --motion-slow, and folds back over the shorter --motion-base. `className` styles the content.
 *
 * Closed, the content is not rendered (a long list costs nothing while shut) unless `keep`; while it folds it is still drawn but
 * `hidden`, so it already left the tab order and the accessibility tree. A part that is open when the page arrives is simply there:
 * only a change moves. Under reduced motion it opens and closes at once (index.css).
 *
 * The space above the content belongs inside (`pt-2`), not to a `gap` of the parent: a gap would appear in one jump before the move.
 */
export function Collapse({ open, keep = false, className, children, ...props }: ComponentProps<'div'> & { open: boolean; keep?: boolean }) {
  // `drawn`: the content is rendered; it stays for one closing transition after `open` turns false.
  const [drawn, setDrawn] = useState(open)
  const [was, setWas] = useState(open)
  const [moved, setMoved] = useState(false)
  if (open !== was) { setWas(open); setMoved(true) }
  if (open && !drawn) setDrawn(true)
  useEffect(() => {
    if (open || !drawn) return
    // the closing transition's length plus a frame; a timer, not transitionend, so a tab in the background or no transition still ends it
    const timer = window.setTimeout(() => setDrawn(false), motionMs('--motion-base') + 20)
    return () => window.clearTimeout(timer)
  }, [open, drawn])
  if (!drawn && !keep) return null
  const pace = cn('ease-out', open ? 'duration-(--motion-slow)' : 'duration-(--motion-base)')
  return (
    // The height eases with the grid-rows trick, so nothing is measured. `starting:` gives the opening its closed start;
    // `transition-discrete` keeps it displayed until the closing ends.
    <div data-collapse="" hidden={!open} {...props}
      className={cn('grid grid-cols-[minmax(0,1fr)]', moved && cn('transition-[grid-template-rows,opacity,display] transition-discrete', pace),
        open ? cn('grid-rows-[1fr]', moved && 'starting:grid-rows-[0fr] starting:opacity-0') : 'grid-rows-[0fr] opacity-0')}>
      {/* Clipped only while it moves (animate-clip): an open part must not cut a focus ring or a list that hangs over its edge. */}
      <div className={cn('min-h-0 min-w-0', open ? moved && 'animate-clip' : 'overflow-hidden')}>
        <div className={className}>{children}</div>
      </div>
    </div>
  )
}
