// The example of what the shared research sends (first-run setup and Settings → Privacy, flow 17): one claim with every field
// of the wire schema and nothing else, and PRIVACY.md and the Privacy screen describing what is sent in the same words.
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import core from '../../locales/en/core.json'
import { CommunityExample } from './CommunitySection'
import { COMMUNITY_EXAMPLE } from './communityExample'

const CLAIM_FIELDS = ['cve', 'product', 'scheme', 'status', 'scope', 'introduced', 'fixed', 'last_affected', 'url', 'quote', 'quote_check', 'model',
  'researched_at', 'record_modified']

describe('the shared research example', () => {
  it('has the submission keys and one claim with exactly the fields of the wire schema', () => {
    expect(Object.keys(COMMUNITY_EXAMPLE).sort()).toEqual(['box_version', 'claims', 'contributor', 'schema'])
    const ex = COMMUNITY_EXAMPLE as { claims: Record<string, unknown>[] }
    expect(Object.keys(ex.claims[0]!).sort()).toEqual([...CLAIM_FIELDS].sort())
    expect(ex.claims[0]!.scheme).toBe('dotted/1')
    for (const gone of ['line', 'verdict', 'basis', 'reason', 'applies_to', 'ranges', 'page_fetched', 'line_rule']) expect(ex.claims[0]).not.toHaveProperty(gone)
  })

  it('is shown as it would be sent', () => {
    render(<CommunityExample example={COMMUNITY_EXAMPLE} />)
    const shown = screen.getByTestId('community-example').textContent ?? ''
    expect(JSON.parse(shown)).toEqual(COMMUNITY_EXAMPLE)
    expect(screen.getByText('One submission with every field a real one has: one claim of a researched CVE.')).toBeInTheDocument()
  })

  it('PRIVACY.md and the Privacy screen describe what is sent in the same words', () => {
    const line = readFileSync(resolve(__dirname, '../../../../PRIVACY.md'), 'utf8').split('\n').find((l) => l.startsWith('| 17 | '))!
    const what = line.replace(/^\||\|$/g, '').split(/ \| /).map((c) => c.trim())[2]!.replaceAll('**', '')
    const screenText = (core as { privacy: { flow: Record<string, { what: string }> } }).privacy.flow['17']!.what
    expect(screenText).toBe(what)
    for (const part of ['the scheme they are written in', 'derived from nothing on the box', 'or the CVEs the box could not settle', 'which release line the box researched', "this box's own verdict",
      'what the page says of the versions it does not list', 'every release train its sources state',
      'where the box found that quote', "the record's page on www.cve.org"]) expect(what).toContain(part)
  })
})
