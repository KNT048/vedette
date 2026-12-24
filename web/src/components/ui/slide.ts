import { isStill } from '@/lib/motion'
import { useEffect, useRef, type RefObject } from 'react'

/** A motion token of index.css (`--motion-base`) in milliseconds, for what a script has to time. */
export function motionMs(token: '--motion-fast' | '--motion-base' | '--motion-slow'): number {
  return parseFloat(getComputedStyle(document.documentElement).getPropertyValue(token)) || 180
}

const chosen = (box: HTMLElement) => box.querySelector<HTMLElement>(':scope > [role="tab"][data-state="active"], :scope > [aria-pressed="true"]')

/**
 * The mark of the chosen item (a tab's underline, a segment's surface) slides from the item chosen before to the new one, so the eye
 * keeps its place in the row. The mark is the item's own `pseudo` element, at rest exactly where CSS draws it: nothing is measured
 * until the choice changes, so a resize, a wrap or a late font can never leave it out of place. What it opens comes in by itself (app/viewMotion.ts).
 */
export function useSlide<T extends HTMLElement>(pseudo: '::before' | '::after'): RefObject<T | null> {
  const ref = useRef<T>(null)
  useEffect(() => {
    const box = ref.current
    if (!box || typeof box.animate !== 'function') return
    let last = chosen(box)
    // Seen in the DOM, not from a prop: Radix keeps an uncontrolled tab's value to itself. Runs before the next paint.
    const seen = new MutationObserver(() => {
      const now = chosen(box)
      if (!now || now === last) return
      const from = last
      last = now
      if (!from?.isConnected || isStill()) return
      const a = from.getBoundingClientRect()
      const b = now.getBoundingClientRect()
      if (a.top !== b.top) return // the row wrapped: a mark crossing lines would only distract
      now.animate([{ left: `${a.left - b.left}px`, right: `${b.right - a.right}px` }, { left: '0px', right: '0px' }],
        { duration: motionMs('--motion-base'), easing: 'cubic-bezier(.2, .7, .2, 1)', pseudoElement: pseudo })
    })
    seen.observe(box, { subtree: true, attributes: true, attributeFilter: ['data-state', 'aria-pressed'] })
    return () => seen.disconnect()
  }, [pseudo])
  return ref
}
