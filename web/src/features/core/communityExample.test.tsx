// The example of what the shared research sends (first-run setup and Settings → Privacy, flow 17): one researched item with every field
// of the wire schema and nothing else, and PRIVACY.md and the Privacy screen describing what is sent in the same words.
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import core from '../../locales/en/core.json'
import { CommunityExample } from './CommunitySection'
import { COMMUNITY_EXAMPLE } from './communityExample'

const ITEM_FIELDS = ['cve', 'product', 'line', 'verdict', 'scope', 'basis', 'url', 'quote', 'quote_check', 'model', 'researched_at', 'ranges',
  'applies_to', 'reason', 'record_modified', 'page_fetched', 'line_rule', 'scheme']

describe('the shared research example', () => {
  it('has the submission keys and one item with exactly the fields of the wire schema', () => {
    expect(Object.keys(COMMUNITY_EXAMPLE).sort()).toEqual(['box_version', 'contributor', 'items', 'schema'])
    const ex = COMMUNITY_EXAMPLE as { items: Record<string, unknown>[] }
    expect(Object.keys(ex.items[0]!).sort()).toEqual([...ITEM_FIELDS].sort())
    expect(ex.items[0]!.scheme).toBe('dotted/1')
  })

  it('is shown as it would be sent', () => {
    render(<CommunityExample example={COMMUNITY_EXAMPLE} />)
    const shown = screen.getByTestId('community-example').textContent ?? ''
    expect(JSON.parse(shown)).toEqual(COMMUNITY_EXAMPLE)
    expect(screen.getByText('One submission with every field a real one has: a researched item.')).toBeInTheDocument()
  })

  it('PRIVACY.md and the Privacy screen describe what is sent in the same words', () => {
    const line = readFileSync(resolve(__dirname, '../../../../PRIVACY.md'), 'utf8').split('\n').find((l) => l.startsWith('| 17 | '))!
    const what = line.replace(/^\||\|$/g, '').split(/ \| /).map((c) => c.trim())[2]!.replaceAll('**', '')
    const screenText = (core as { privacy: { flow: Record<string, { what: string }> } }).privacy.flow['17']!.what
    expect(screenText).toBe(what)
    for (const part of ['the scheme they are written in', 'derived from nothing on the box', 'or the CVEs the box could not settle']) expect(what).toContain(part)
  })
})
