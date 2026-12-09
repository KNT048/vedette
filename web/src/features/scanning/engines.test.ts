import { describe, expect, it } from 'vitest'
import { RunEngine, RunStep } from './contract'
import { enginesMock } from './mocks'
import { exposureStepRuns, REASONS } from './runStepsMock'

describe('the engines the mock answers', () => {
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
