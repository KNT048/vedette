// A CVE whose rows list every version of a product the line runs, the line having no version Vedette can read, is a possible CVE
// (undecided every_version): the person confirms it runs on the device (Mark as affected) or adds the version, and the line's input
// asks for the version. Every undecided reason has its sentence, so none shows its raw key.
import { describe, expect, it } from 'vitest'
import findings from '@/locales/en/findings.json'
import { Undecided } from './contract'
import type { PossibleRow } from './types'
import { inputOf, type PossibleLine } from './Possible'

const device = { id: 'a-1', name: 'nas01' }
function lineOf(version: string | null): PossibleLine {
  const software = { id: 's-1', name: 'Photo Station', version }
  const r = { id: 'q-1', cve: 'CVE-2026-0002', kind: 'no_range_data', device, software, exploited: true, state: 'possible',
    undecided: { reason: 'every_version' } } as unknown as PossibleRow
  return { key: 'a-1|s-1', device, software, rows: [r] } as unknown as PossibleLine
}

describe('every version listed, no version read', () => {
  it('the line asks for the version, or a version written as the rows read it', () => {
    expect(inputOf(lineOf(null))).toBe('version')
    expect(inputOf(lineOf('15.2(4)M3'))).toBe('change_version')
  })
  it('its sentence names the software and the device, and every undecided reason has one', () => {
    const reasons = findings.possible.reason as Record<string, string>
    expect(reasons.every_version).toContain('{{software}}')
    expect(reasons.every_version).toContain('{{device}}')
    expect(Undecided.shape.reason.options.filter((r) => !reasons[r])).toEqual([])
  })
})
