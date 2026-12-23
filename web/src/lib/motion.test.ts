import { afterEach, describe, expect, it, vi } from 'vitest'
import { initMotion, lessMotion, setMotion } from './motion'

afterEach(() => { setMotion('system'); vi.unstubAllGlobals() })

describe('motion', () => {
  it('follows the computer until the person asks for every motion', () => {
    vi.stubGlobal('matchMedia', () => ({ matches: true }))
    expect(lessMotion()).toBe(true)
    setMotion('full')
    expect(document.documentElement.dataset.motion).toBe('full')
    expect(lessMotion()).toBe(false)
    setMotion('system')
    expect(document.documentElement.dataset.motion).toBeUndefined()
    expect(lessMotion()).toBe(true)
  })
  it('a choice made in another tab applies to this one', () => {
    initMotion()
    localStorage.setItem('vedette-motion', 'full')
    window.dispatchEvent(new StorageEvent('storage', { key: 'vedette-motion', newValue: 'full' }))
    expect(document.documentElement.dataset.motion).toBe('full')
  })
})
