import { afterEach, expect, it, vi } from 'vitest'
import { initMotion, isStill } from './motion'

afterEach(() => { vi.unstubAllGlobals(); delete document.documentElement.dataset.still })

it('a person gets the motion, also on a computer that asks for less; a browser driven by a program does not', () => {
  vi.stubGlobal('matchMedia', () => ({ matches: true }))
  initMotion()
  expect(isStill()).toBe(false)
  vi.stubGlobal('navigator', { webdriver: true })
  initMotion()
  expect(isStill()).toBe(true)
})
