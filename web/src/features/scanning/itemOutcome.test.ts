import { describe, expect, it } from 'vitest'
import i18n from '@/lib/i18n'
import { itemOutcome } from './itemOutcome'

const t = i18n.getFixedT(null, 'scanning')
const ts = i18n.getFixedT(null, 'scan')
const say = (module: string, kind: string, o: string) => itemOutcome(t, ts, module, kind, o)

// The run page names each item's outcome in words: a device check's reach, OS and comparison rows, and a vulnerability check's
// identification rows, never the code the box stores.
describe('itemOutcome', () => {
  it('says a device check reach in words, with what cut it short', () => {
    expect(say('sensor-active', 'check', 'top1000')).toBe('its 1,000 most used ports and the extra ports scanned')
    expect(say('sensor-active', 'check', 'top100_no_answer')).toBe('gentle scan of its 100 most used ports; incomplete: no port answered')
    expect(say('sensor-active', 'check', 'top1000_part_timeout')).toBe(
      'its 1,000 most used ports and the extra ports scanned; the scan of the extra ports did not finish; incomplete: nmap gave up before it listed the ports')
  })

  it('never shows a device check code', () => {
    for (const [kind, o] of [['os', 'recorded'], ['os', 'changed'], ['os', 'before'], ['compare', 'compared'], ['compare', 'compared_part'], ['check', 'all'], ['check', 'extra']]) {
      expect(say('sensor-active', kind!, o!)).not.toMatch(/^[a-z]+(_[a-z]+)*$/)
    }
    // the OS a check read is its reading, never the device's OS
    expect(say('sensor-active', 'os', 'recorded')).toContain('the device page shows the one from the best source')
  })

  it('names a vulnerability check identification row by its reason', () => {
    expect(say('scan', 'identification', 'os_unconfirmed')).toBe('OS only guessed')
    expect(say('scan', 'identification', 'extra_only')).toBe('Seen only on its extra ports')
    expect(say('scan', 'identification', 'recorded')).toBe('Identified')
    expect(say('scan', 'device', 'matched')).toBe('Matches, still vulnerable')
  })

  it('keeps the shared words of other runs', () => {
    expect(say('exposure', 'verdict', 'open')).toBe('open')
  })
})
