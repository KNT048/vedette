import { readdirSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { describe, expect, it, vi } from 'vitest'

// The sample-data modules read each other's exports while they load (a handler array spread into another, a box seeded at load).
// Some of them import each other, so what a module sees at load depends on which of them a bundle reaches first: in the real build
// the preview failed to start with "X is not iterable" ("this browser blocked the service worker") while every unit test, which
// loads them in one fixed order, passed. Loading each one first, in a fresh module graph, covers every entry into a cycle.

const SRC = resolve(__dirname, '..')
const entries = [
  ...readdirSync(join(SRC, 'mocks')).filter((f) => /^[\w-]+\.ts$/.test(f) && !f.endsWith('.test.ts') && f !== 'browser.ts' && f !== 'http.ts').map((f) => `@/mocks/${f.slice(0, -3)}`),
  ...readdirSync(join(SRC, 'features'), { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .flatMap((d) => readdirSync(join(SRC, 'features', d.name)).filter((f) => /^[\w-]*[mM]ocks?[\w-]*\.ts$/.test(f)).map((f) => `@/features/${d.name}/${f.slice(0, -3)}`)),
]

describe('sample-data modules load in any order', () => {
  it('has entries to try', () => expect(entries.length).toBeGreaterThan(20))
  it.each(entries)('%s first', async (entry) => {
    vi.resetModules()
    await expect(import(/* @vite-ignore */ entry)).resolves.toBeDefined()
  })
  it('builds every handler list after loading the handlers first, then each module again', async () => {
    vi.resetModules()
    const { handlers } = await import('@/mocks/handlers')
    expect(handlers.length).toBeGreaterThan(100)
    expect(handlers.every((h) => typeof h === 'object' && h !== null)).toBe(true)
  })
})
