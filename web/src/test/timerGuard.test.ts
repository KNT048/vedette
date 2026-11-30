// A timer that sets React state must end with its component: a setTimeout whose callback calls a state setter (setX(…)) in a file
// that never calls clearTimeout runs after the component is gone (a dialog closed, a page left, a test torn down) and sets state on
// nothing; in tests it fires after teardown as an unhandled error. Keep the id (a ref or an effect's local) and clear it on unmount.
// Reads every non-test .ts/.tsx under features/, components/, app/ and lib/.
import { readdirSync, readFileSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { describe, expect, it } from 'vitest'

const SRC = resolve(process.cwd(), 'src') // vitest runs from web/
const ROOTS = ['features', 'components', 'app', 'lib']

export const stateTimers = (text: string) => /clearTimeout\(/.test(text) ? 0 : [...text.matchAll(/setTimeout\(\s*\(\)\s*=>\s*\{?\s*set[A-Z]\w*\(/g)].length

describe('timer guard', () => {
  it('finds a state timer that is never cleared', () => {
    expect(stateTimers('setCopied(true)\nsetTimeout(() => setCopied(false), 1500)')).toBe(1)
    expect(stateTimers('const id = setTimeout(() => setSettled(v), 300)\nreturn () => clearTimeout(id)')).toBe(0)
    expect(stateTimers("setTimeout(() => document.getElementById('x')?.focus(), 0)")).toBe(0)
  })

  it('every timer that sets state is cleared in its file', () => {
    const bad = ROOTS.flatMap((root) => readdirSync(join(SRC, root), { recursive: true, encoding: 'utf8' })
      .filter((f) => /\.tsx?$/.test(f) && !/\.test\.tsx?$/.test(f) && !/mocks/.test(f))
      .map((f) => join(SRC, root, f))
      .filter((p) => stateTimers(readFileSync(p, 'utf8')) > 0)
      .map((p) => relative(SRC, p).split('\\').join('/')))
    expect(bad).toEqual([])
  })
})
