import { useRef, useState } from 'react'
import { act, render } from '@testing-library/react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { useViewMotion } from './viewMotion'

const moved: Element[] = []
beforeEach(() => {
  moved.length = 0
  Element.prototype.animate = function (this: Element) { moved.push(this); return {} as Animation }
  vi.spyOn(Element.prototype, 'getBoundingClientRect').mockReturnValue({ height: 100 } as DOMRect)
})
afterEach(() => { vi.restoreAllMocks(); delete (Element.prototype as { animate?: unknown }).animate; delete document.documentElement.dataset.still })

let set: (p: Partial<S>) => void
type S = { path: string; tab: string; chip: string; rows: string[]; entering: boolean }
function Page() {
  const [s, setS] = useState<S>({ path: '/a', tab: 'one', chip: 'all', rows: ['a', 'b', 'c'], entering: false })
  const main = useRef<HTMLElement>(null)
  useViewMotion(main, s.path)
  set = (p) => setS((o) => ({ ...o, ...p }))
  return (
    <main ref={main} className={s.entering ? 'page-enter' : ''}>
      <div role="tablist">{['one', 'two'].map((x) => <button key={x} role="tab" data-state={s.tab === x ? 'active' : 'inactive'}>{x}</button>)}</div>
      <button role="radio" aria-checked={s.chip === 'few'}>few</button>
      <div key={s.tab + s.path}><h2>{s.tab}</h2><table><tbody>{s.rows.map((r) => <tr key={r}><td>{r}</td></tr>)}</tbody></table></div>
    </main>
  )
}
const change = async (p: Partial<S>) => { moved.length = 0; await act(async () => { set(p); await Promise.resolve() }) }
const tags = () => moved.map((e) => e.tagName)

it('a tab, a chip and another section bring in what they open, each part once', async () => {
  render(<Page />)
  expect(moved).toEqual([])
  await change({ tab: 'two' })
  expect(tags()).toEqual(['H2', 'TABLE', 'TR', 'TR', 'TR'])
  await change({ chip: 'few' }) // the answer is on its way: nothing yet
  expect(moved).toEqual([])
  await change({ rows: ['a', 'd'] })
  expect(tags()).toEqual(['TR', 'TR'])
  await change({ path: '/b' })
  expect(tags()).toEqual(['H2', 'TABLE', 'TR', 'TR'])
})

it('a list that reads itself again moves nothing, nor a choice while the page itself comes in, nor a browser driven by a program', async () => {
  const one = render(<Page />)
  await change({ rows: ['x', 'y'] })
  expect(moved).toEqual([])
  await change({ entering: true })
  await change({ tab: 'two' })
  expect(moved).toEqual([])
  one.unmount()
  document.documentElement.dataset.still = ''
  render(<Page />)
  await change({ tab: 'two' })
  expect(moved).toEqual([])
})

it('a list read again long after the choice moves nothing', async () => {
  render(<Page />)
  await change({ chip: 'few' })
  const now = performance.now()
  vi.spyOn(performance, 'now').mockReturnValue(now + 5000)
  await change({ rows: ['z'] })
  expect(moved).toEqual([])
})
