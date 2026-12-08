import { useEffect, useState, type ComponentProps } from 'react'
import { cn } from '@/lib/utils'

/**
 * A part that opens and closes on its height (a fix's CVE rows, a group of settings): it grows from nothing to its content in
 * --motion-base and shrinks back. Closed, its content is not rendered (a long list costs nothing while shut); while it shrinks the
 * content stays drawn but `hidden`, so it already leaves the tab order and the accessibility tree. Under reduced motion it opens and
 * closes at once (index.css). The height eases with the grid-rows trick, so no height is measured.
 */
export function Collapse({ open, className, children, ...props }: ComponentProps<'div'> & { open: boolean }) {
  // `drawn`: the content is rendered; it stays for one closing transition after `open` turns false.
  const [drawn, setDrawn] = useState(open)
  if (open && !drawn) setDrawn(true)
  useEffect(() => {
    if (open || !drawn) return
    // the closing transition's length plus a frame; a timer, not transitionend, so a tab in the background or no transition still ends it
    const ms = parseFloat(getComputedStyle(document.documentElement).getPropertyValue('--motion-base')) || 180
    const timer = window.setTimeout(() => setDrawn(false), ms + 20)
    return () => window.clearTimeout(timer)
  }, [open, drawn])
  if (!drawn) return null
  return (
    <div data-collapse="" hidden={!open} {...props}
      // `starting:` gives the opening its 0fr start; `transition-discrete` keeps it displayed until the closing ends
      className={cn('grid transition-[grid-template-rows,display] transition-discrete duration-(--motion-base) ease-out', open ? 'grid-rows-[1fr] starting:grid-rows-[0fr]' : 'grid-rows-[0fr]')}>
      <div className={cn('min-h-0 overflow-hidden', className)}>{children}</div>
    </div>
  )
}
