// What a person opens inside a page comes in the way a page does (index.css, page-enter): the panel of a tab, the list behind a chip or a
// segment, a section of Settings. One place for every page: the shell sees the choice change in the DOM and lets what the page then draws
// rise once. A list that reads itself again, a search being typed and "Show more" change no choice, so they move nothing.
import { useLayoutEffect, useRef, type RefObject } from 'react'
import { isStill } from '@/lib/motion'
import { motionMs } from '@/components/ui/slide'

/** How long after the choice an answer still comes in with a move; later ones are simply there. */
const ARMED_MS = 2000
const LIST = '.lt, tbody, ul'
/** Rows after these come with the last of them; a long list's end is out of sight. */
const ROWS = 14
const MAX_ROWS = 40
/** Smaller parts (a chip, a mark, a line under a field) are not what was opened. */
const MIN_BLOCK = 48

const rise = (el: Element, by: number, delay: number) =>
  el.animate([{ opacity: 0, transform: `translateY(${by}px)` }, {}], { duration: motionMs('--motion-base'), delay, easing: 'cubic-bezier(.2, .7, .2, 1)', fill: 'backwards' })

/** A tab, a chip (a radio button drawn as one) or a segment that has just become the chosen one. */
const chosen = (el: Element) => (el.getAttribute('role') === 'tab' ? el.getAttribute('data-state') === 'active'
  : el.getAttribute(el.getAttribute('role') === 'radio' ? 'aria-checked' : 'aria-pressed') === 'true')

/** Lets what a choice inside `main` opens come in; `path` is a choice too when the page around it stays (the sections of Settings). */
export function useViewMotion(main: RefObject<HTMLElement | null>, path: string) {
  const until = useRef(0)
  const done = useRef(new WeakSet<Element>())
  /** What the person does next (a key, a press) ends it: what that brings is not what the choice opened. */
  const disarm = () => { until.current = 0 }
  const arm = () => { until.current = performance.now() + ARMED_MS; done.current = new WeakSet() }
  const first = useRef(path)
  // before the observer hears of the same commit: a layout effect runs first, a mutation observer after it, both before the paint
  useLayoutEffect(() => {
    if (first.current === path) return
    first.current = path
    arm()
  }, [path])
  useLayoutEffect(() => {
    const box = main.current
    if (!box || typeof box.animate !== 'function' || isStill()) return
    const rows = (list: Element) => {
      if (done.current.has(list)) return
      done.current.add(list)
      ;[...list.children].slice(0, MAX_ROWS).forEach((r, i) => rise(r, 12, 32 + Math.min(i, ROWS - 1) * 12))
    }
    const block = (el: Element) => {
      if (done.current.has(el) || !el.isConnected || el.matches('.late, .skeleton') || el.getBoundingClientRect().height < MIN_BLOCK) return
      done.current.add(el)
      let at = el
      while (at.children.length === 1 && !at.matches(LIST)) at = at.children[0]!
      if (at.matches(LIST)) { rows(at); return }
      if (!at.children.length || at.matches('tr, table, svg')) { rise(at, 8, 0); return }
      ;[...at.children].forEach((c, i) => { done.current.add(c); if (!c.matches('.late, .skeleton')) rise(c, 8, Math.min(i, 4) * 25) })
      at.querySelectorAll(LIST).forEach((l) => { if (!l.parentElement?.closest(LIST)) rows(l) })
    }
    const seen = new MutationObserver((all) => {
      if (all.some((m) => m.type === 'attributes' && m.attributeName !== 'hidden' && chosen(m.target as Element))) arm()
      // the page itself is still coming in: its own entrance covers what arrives (page-enter)
      if (performance.now() > until.current || box.classList.contains('page-enter')) return
      const opened = new Set<Element>()
      for (const m of all) {
        const at = m.target as Element
        if (at.closest('[role="tablist"], aside, nav')) continue // the tabs and a menu beside the page stay where they are
        if (m.type === 'attributes') { if (m.attributeName === 'hidden' && !at.hasAttribute('hidden')) opened.add(at) }
        else if (at.matches(LIST) && !at.parentElement?.closest(LIST)) rows(at)
        else if (!at.closest(LIST)) m.addedNodes.forEach((n) => { if (n instanceof Element) opened.add(n) })
      }
      // a panel is shown and filled in one go: it comes in as one, not once more for each part put into it
      for (const el of opened) if (![...opened].some((o) => o !== el && o.contains(el))) block(el)
    })
    seen.observe(box, { subtree: true, childList: true, attributes: true, attributeFilter: ['data-state', 'aria-pressed', 'aria-checked', 'hidden'] })
    // pointerdown, not click: some tabs change on the press itself, before the click
    for (const e of ['pointerdown', 'keydown', 'input']) box.addEventListener(e, disarm, true)
    return () => {
      seen.disconnect()
      for (const e of ['pointerdown', 'keydown', 'input']) box.removeEventListener(e, disarm, true)
    }
  }, [main])
}
