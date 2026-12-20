import { describe, expect, it } from 'vitest'
import { renderHook } from '@testing-library/react'
import i18n from '@/lib/i18n'
import { useStepWords } from './rest'
import { useFixTitle } from './parts'
import type { Fix } from './types'

const fix = (kind: Fix['kind'], version: string | null, channel: Fix['channel'] = 'public'): Fix =>
  ({ key: `x|${kind}|${version ?? ''}`, kind, product: 'Juniper Junos OS', version, ref: null, channel, url: null })

// One software line of a device is one step: what the step's release does not fix is said on its row, in the words of its kind.
describe('useStepWords', () => {
  it('names the release, the missing fix and the line change of a Junos step', () => {
    const { result } = renderHook(() => useStepWords())
    const step = fix('update', '23.2R2-S7.7')
    expect(result.current.line(step, [{ fix: fix('unknown', null), findings: 9 }, { fix: fix('update', '15.1R7-S7'), findings: 1 }]))
      .toBe('Not known to be fixed by this update: 9 CVEs name no fixed release (see the vendor advisory) · 1 CVE is fixed in 15.1R7-S7.')
    expect(result.current.tag(step, fix('update', '15.1R7-S7'))).toBe('Fixed in 15.1R7-S7')
    expect(result.current.lineChange(step, '15.1R7.9')).toContain('23.2R2-S7.7 is on another release line than 15.1R7.9')
    expect(result.current.line(step, [])).toBe('')
    expect(result.current.line(step, [{ fix: fix('unknown', null), findings: 9 }, { fix: fix('update', '15.1R7-S7'), findings: 1 }], 389))
      .toBe('This update clears 379 of 389. Not known to be fixed by it: 9 CVEs name no fixed release (see the vendor advisory) · 1 CVE is fixed in 15.1R7-S7.')
  })

  it('tells an upstream release on a distribution package, a missing package and a subscription apart', () => {
    const { result } = renderHook(() => useStepWords())
    const step = fix('distro_update', '2.4.62-13.el9_9.10')
    expect(result.current.line(step, [{ fix: fix('update', '2.4.69'), findings: 9 }, { fix: fix('distro_update', null), findings: 2 }, { fix: fix('distro_update', '2.4.63-1', 'ubuntu_pro'), findings: 1 }]))
      .toBe('Not known to be fixed by this update: 9 CVEs have only an upstream fix (2.4.69), no fixed package · 2 CVEs have no fixed package yet · 1 CVE is fixed in 2.4.63-1 with Ubuntu Pro.')
    expect(result.current.tag(step, fix('update', '2.4.69'))).toBe('Upstream fix 2.4.69 only')
  })

  it('a step with nothing to install says its rest as more of the same software', () => {
    const { result } = renderHook(() => useStepWords())
    expect(result.current.line(fix('none_yet', null), [{ fix: fix('unknown', null), findings: 1 }]))
      .toBe('Also on this software: 1 CVE names no fixed release (see the vendor advisory).')
  })

  it('says a product at its end of life gets no fix and is replaced', () => {
    const { result } = renderHook(() => useStepWords())
    expect(result.current.line(fix('update', '7.2'), [{ fix: fix('end_of_life', null), findings: 2 }]))
      .toBe('Not known to be fixed by this update: 2 CVEs will get no fix (end of life).')
    expect(result.current.tag(fix('update', '7.2'), fix('end_of_life', null))).toBe('End of life')
    const title = renderHook(() => useFixTitle()).result.current
    expect(title(fix('end_of_life', null))).toBe('Replace Juniper Junos OS: end of life, no fix will come')
  })

  it('the card of a step whose most urgent CVE is in its rest claims no fix for that CVE: it may have none yet', () => {
    const said = i18n.t('findings:byFix.causeRest')
    expect(said).toBe('its most urgent CVE is not known to be fixed by this update')
    expect(said).not.toMatch(/fixed in|another release/)
  })
})
