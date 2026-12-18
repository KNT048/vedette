import { describe, expect, it } from 'vitest'
import { shownKind } from './kinds'

// The type a page shows (inventory INV-44, INV-67): the backend sends an applied type only where it outranks the kind (an unknown
// kind, or a network scan's guess), and the page then shows it, marked as applied; otherwise the kind, or the rules' likely guess.
describe('shownKind', () => {
  const applied = { kind: { value: 'switch' } }
  it('shows an applied type over a stored network scan guess', () => {
    expect(shownKind({ kind: 'router', applied })).toEqual({ kind: 'switch', guessed: true, applied: true })
  })
  it('shows an applied type over an unknown kind', () => {
    expect(shownKind({ kind: 'unknown', applied, guess: { kind: 'printer', confidence: 0.4, evidence: 'port 9100', alternatives: [] } })).toEqual({ kind: 'switch', guessed: true, applied: true })
  })
  it('shows the kind when nothing applied, and the rules\' guess while it is unknown', () => {
    expect(shownKind({ kind: 'router' })).toEqual({ kind: 'router', guessed: false })
    expect(shownKind({ kind: 'unknown', guess: { kind: 'printer', confidence: 0.4, evidence: 'port 9100', alternatives: [] } })).toEqual({ kind: 'printer', guessed: true })
  })
})
