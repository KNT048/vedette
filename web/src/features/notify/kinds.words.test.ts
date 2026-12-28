// Every kind of incident has its own words in each list that names kinds: a new kind that misses one would show as its id or as "other".
import { describe, expect, it } from 'vitest'
import notify from '@/locales/en/notify.json'
import reports from '@/locales/en/reports.json'
import { DetectionKind } from '@/features/reports/contract'
import { AlertTriggerId } from './contract'
import { INCIDENT_KINDS } from './types'

const keys = (o: object) => Object.keys(o)

describe('notify: words for every kind of incident', () => {
  it('on the Incidents page and in the alert settings', () => {
    for (const list of [notify.incidents.kind, notify.incidents.kf, notify.detail.open, notify.cases.title]) {
      expect(keys(list)).toEqual(expect.arrayContaining([...INCIDENT_KINDS]))
    }
    expect(keys(notify.triggers.kind)).toEqual(expect.arrayContaining(AlertTriggerId.options))
  })
  it('in the reports', () => {
    expect(keys(reports.sr.dkind)).toEqual(expect.arrayContaining(DetectionKind.options))
  })
})
