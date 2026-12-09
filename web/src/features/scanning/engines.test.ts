import { afterEach, describe, expect, it } from 'vitest'
import { setDataMode } from '@/mocks/db'
import { RunEngine, RunStep } from './contract'
import { enginesMock } from './mocks'
import { exposureStepRuns, REASONS } from './runStepsMock'

describe('the engines the mock answers', () => {
  afterEach(() => setDataMode('sample'))
  it('follow the contract: a busy nmap lane with both places taken and a queue, a free nuclei lane', () => {
    const items = enginesMock().map((e) => RunEngine.parse(e))
    const nmap = items.find((e) => e.id === 'nmap')!
    expect(nmap.places.map((p) => p.kept_for)).toEqual([null, 'people'])
    expect(nmap.places[0]!.run).toMatchObject({ priority: 'background', requested_by: null })
    expect(nmap.places[0]!.run!.eta_at).not.toBeNull()
    expect(nmap.places[1]!.run).toMatchObject({ priority: 'person', eta_at: null })
    expect(nmap.waiting).toMatchObject({ people: 1, scheduled: 0, background: 5 })
    expect(nmap.waiting.next?.why).toMatch(/^Queued behind/)
    expect(nmap.background_eta_at).not.toBeNull()
    const nuclei = items.find((e) => e.id === 'nuclei')!
    expect(nuclei.places).toEqual([{ kept_for: null, run: null }])
    expect(nuclei.waiting.next).toBeNull()
    expect(nuclei.background_eta_at).toBeNull()
  })

  it('a clean install has no run on any lane and nothing waiting', () => {
    setDataMode('clean')
    const items = enginesMock().map((e) => RunEngine.parse(e))
    expect(items.flatMap((e) => e.places.map((p) => p.run))).toEqual([null, null, null])
    expect(items.map((e) => e.waiting)).toEqual([{ people: 0, scheduled: 0, background: 0, next: null }, { people: 0, scheduled: 0, background: 0, next: null }])
  })

  it('give every step that did not run a cause and the box\'s sentence for it', () => {
    for (const r of exposureStepRuns()) {
      for (const s of r.steps) {
        RunStep.parse(s)
        if (s.status === 'skipped') expect(s.cause, `${r.id} step ${s.seq}`).not.toBeNull()
        expect(s.reason).toBe(s.cause ? REASONS[s.cause] : null)
      }
    }
  })
})
