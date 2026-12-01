// The example of what the shared research sends (first-run setup and Settings → Privacy, flow 17): one researched item and one question
// the box could not settle, with every field of the wire schema, and PRIVACY.md and the Privacy screen describing the question's fields
// in the same words.
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import core from '../../locales/en/core.json'
import { CommunityExample } from './CommunitySection'
import { COMMUNITY_EXAMPLE } from './communityExample'

const ITEM_FIELDS = ['cve', 'product', 'line', 'verdict', 'scope', 'basis', 'url', 'quote', 'quote_check', 'model', 'researched_at', 'ranges',
  'applies_to', 'reason', 'record_modified', 'page_fetched', 'line_rule', 'scheme']
const QUESTION_FIELDS = ['cve', 'product', 'line', 'line_rule', 'cause', 'record_modified', 'asked_at']
const CAUSES = ['vendor_silent', 'page_unreadable', 'ai_unsure', 'pending_nvd']

describe('the shared research example', () => {
  it('has one item and one question with exactly the fields of the wire schema', () => {
    const ex = COMMUNITY_EXAMPLE as { items: Record<string, unknown>[]; questions: Record<string, unknown>[] }
    expect(Object.keys(ex.items[0]!).sort()).toEqual([...ITEM_FIELDS].sort())
    expect(ex.items[0]!.scheme).toBe('dotted/1')
    expect(Object.keys(ex.questions[0]!).sort()).toEqual([...QUESTION_FIELDS].sort())
    expect(CAUSES).toContain(ex.questions[0]!.cause)
  })

  it('is shown as it would be sent, the question with its cause', () => {
    render(<CommunityExample example={COMMUNITY_EXAMPLE} />)
    const shown = screen.getByTestId('community-example').textContent ?? ''
    expect(JSON.parse(shown)).toEqual(COMMUNITY_EXAMPLE)
    expect(shown).toContain('"questions": [')
    expect(shown).toContain('"cause": "page_unreadable"')
    expect(screen.getByText('One submission with every field a real one has: a researched item and a question the box could not settle.')).toBeInTheDocument()
  })

  it('PRIVACY.md and the Privacy screen describe what a question carries in the same words', () => {
    const line = readFileSync(resolve(__dirname, '../../../../PRIVACY.md'), 'utf8').split('\n').find((l) => l.startsWith('| 17 | '))!
    const what = line.replace(/^\||\|$/g, '').split(/ \| /).map((c) => c.trim())[2]!.replaceAll('**', '')
    const screenText = (core as { privacy: { flow: Record<string, { what: string }> } }).privacy.flow['17']!.what
    expect(screenText).toBe(what)
    for (const part of ['the questions the box could not settle from public evidence', 'the release line when the product\'s version scheme reads one and it is no version installed on the box',
      'the version of the box\'s release-line rule', 'no vendor page states more than the CVE record', 'the vendor\'s page cannot be read by a program',
      'the research read the pages and could not tell', 'NVD has not listed the affected versions yet', 'the date of the CVE record\'s last change the box read',
      'the day the box last tried', 'never which version, device or network', 'the scheme they are written in']) expect(what).toContain(part)
  })
})
