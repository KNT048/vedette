// What a press answers is never out of sight. A form longer than the window (or a drawer's scrolling body) often says what went wrong
// far from the button that was pressed: the person then sees nothing happen. This watches, after a press, for a message
// (role="alert") or a field marked invalid that appears in the same page or dialog, and scrolls to it when it is out of view; a field
// of the submitted form also takes the focus. It stops at the person's next move, so it never pulls the page from under them. Installed
// once (App); no form needs code of its own.

const SUBMIT_MS = 30_000 // a save the box takes long to answer
const CLICK_MS = 10_000
const HIT = '[role="alert"],[aria-invalid="true"]'
const ROOT = '[role="dialog"],[role="alertdialog"],main'

/** Whether the person can see `el` now: inside the window, inside every box that scrolls around it, not under a save bar that sticks. */
export function inView(el: Element): boolean {
  const r = el.getBoundingClientRect()
  let top = 0
  let bottom = window.innerHeight
  for (let p = el.parentElement; p && p !== document.body; p = p.parentElement) {
    if (!/auto|scroll/.test(getComputedStyle(p).overflowY)) continue
    const b = p.getBoundingClientRect()
    top = Math.max(top, b.top)
    bottom = Math.min(bottom, b.bottom)
  }
  for (const bar of document.querySelectorAll('[data-save-bar]')) if (!bar.contains(el)) {
    const b = bar.getBoundingClientRect()
    if (b.height > 0 && b.top > window.innerHeight / 2) bottom = Math.min(bottom, b.top)
  }
  // the first line of a tall message is enough
  return r.top >= top && Math.min(r.bottom, r.top + 48) <= bottom
}

export function installPressFeedback(): () => void {
  let watch: { root: Element; form: Element | null; until: number } | null = null
  let hits: Element[] = []
  let timer: ReturnType<typeof setTimeout> | undefined

  const show = () => {
    timer = undefined
    const w = watch
    const found = hits.filter((el) => el.isConnected && w?.root.contains(el) && el.matches(HIT))
    hits = []
    if (!w || !w.root.isConnected || !found.length || Date.now() > w.until) return
    found.sort((a, b) => (a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING ? -1 : 1))
    const invalid = w.form ? found.find((el) => el.matches('[aria-invalid="true"]') && w.form!.contains(el)) : undefined
    // a message the person already sees answers the press, wherever the others are
    const target = invalid ?? (found.some(inView) ? undefined : found[0])
    if (!target) return
    if (invalid instanceof HTMLElement && document.activeElement?.getAttribute('aria-invalid') !== 'true') invalid.focus({ preventScroll: true })
    if (!inView(target)) target.scrollIntoView({ block: 'center' })
  }
  const found = (list: Iterable<Element>) => {
    hits.push(...list)
    if (hits.length) timer ??= setTimeout(show, 0)
  }
  const observer = new MutationObserver((records) => {
    for (const m of records) {
      if (m.type === 'attributes') { if (m.target instanceof Element && m.target.matches(HIT)) found([m.target]); continue }
      // new words in a message that was there already (the same Notice with another refusal)
      const at = m.target instanceof Element ? m.target : m.target.parentElement
      const said = at?.closest('[role="alert"]')
      if (said) found([said])
      for (const n of m.addedNodes) if (n instanceof Element) found(n.matches(HIT) ? [n] : n.querySelectorAll(HIT))
    }
  })
  const stop = () => { watch = null; hits = []; observer.disconnect() }
  const start = (from: Element, form: Element | null, ms: number) => {
    const root = from.closest(ROOT)
    if (!root) return
    observer.disconnect()
    hits = []
    watch = { root, form, until: Date.now() + ms }
    observer.observe(root, { subtree: true, childList: true, characterData: true, attributes: true, attributeFilter: ['aria-invalid', 'role'] })
  }
  const onSubmit = (e: Event) => {
    if (!(e.target instanceof HTMLFormElement)) return
    const form = e.target
    start(form, form, SUBMIT_MS)
    // the same mistake as the last time changes nothing on the page: point at it again
    setTimeout(() => { if (watch?.form === form && !hits.length) found(form.querySelectorAll('[aria-invalid="true"]')) }, 0)
  }
  const onClick = (e: Event) => {
    const button = e.target instanceof Element ? e.target.closest('button') : null
    // a submit button starts its form's watch by the submit event; a tab opens something else
    if (button && button.type !== 'submit' && button.getAttribute('role') !== 'tab') start(button, null, CLICK_MS)
  }
  document.addEventListener('submit', onSubmit, true)
  document.addEventListener('click', onClick, true)
  const moves = ['pointerdown', 'keydown', 'wheel', 'touchmove'] as const
  for (const m of moves) document.addEventListener(m, stop, { capture: true, passive: true })
  return () => {
    stop()
    clearTimeout(timer)
    document.removeEventListener('submit', onSubmit, true)
    document.removeEventListener('click', onClick, true)
    for (const m of moves) document.removeEventListener(m, stop, true)
  }
}
