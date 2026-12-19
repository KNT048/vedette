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

  it('says plainly that the AI provider refused the request and when Vedette tries again, never the hook sentence', async () => {
    const t = i18n.createInstance()
    await t.init({ lng: 'en', resources: { en: { findings } }, defaultNS: 'findings', interpolation: { escapeValue: false } })
    const fixed = t.getFixedT('en', 'findings')
    const later = heldLine(fixed, { until: '2026-12-20T10:00:00.000Z', reason: 'request_refused' })
    expect(later).toMatch(/^The AI reads this again after .+: your AI provider refused the request Vedette sent\.$/)
    const final = heldLine(fixed, { until: null, reason: 'request_refused' })
    expect(final).toBe('Your AI provider refused the request Vedette sent, so Vedette tries again after the next Vedette update. Check it yourself, or route another AI model to research.')
    for (const line of [later, final]) expect(line).not.toMatch(/hook/)
  })
})
