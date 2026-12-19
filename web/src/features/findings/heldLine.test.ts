import { describe, expect, it } from 'vitest'
import i18n from 'i18next'
import { heldLine } from './Possible'
import findings from '@/locales/en/findings.json'

describe('heldLine', () => {
  it('says when the automatic reading reads a held CVE again, or that it waits for a person once its tries are used up', async () => {
    const t = i18n.createInstance()
    await t.init({ lng: 'en', resources: { en: { findings } }, defaultNS: 'findings', interpolation: { escapeValue: false } })
    const fixed = t.getFixedT('en', 'findings')
    expect(heldLine(fixed, { until: '2026-12-20T10:00:00.000Z', reason: 'ai_failed' })).toMatch(/^The AI reads this again after .+: the AI provider did not answer\.$/)
    expect(heldLine(fixed, { until: null, reason: 'answer_unusable' })).toBe(
      'The AI does not read this again by itself: its last answer was not in the format Vedette needs or was cut off. Check it yourself, or route another AI model to research.')
  })
})
