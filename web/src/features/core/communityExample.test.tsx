// The example of what the shared research sends (first-run setup and Settings → Privacy, flow 17): one claim with every field
// of the wire schema and nothing else, and PRIVACY.md and the Privacy screen describing what is sent in the same words.
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import core from '../../locales/en/core.json'
import { CommunityExample } from './CommunitySection'
import { COMMUNITY_EXAMPLE, COMMUNITY_IDENTITY_EXAMPLE } from './communityExample'

const CLAIM_FIELDS = ['cve', 'product', 'scheme', 'status', 'scope', 'introduced', 'fixed', 'last_affected', 'url', 'quote', 'quote_check', 'model',
  'researched_at', 'record_modified']
// The fields of one software identification on the wire (communityfeed.Identity; the backend's test holds its example to the same list).
const IDENTITY_FIELDS = ['kind', 'key_version', 'publisher', 'name', 'maps_to', 'cve', 'model', 'made']

describe('the shared research example', () => {
  it('has the submission keys and one claim with exactly the fields of the wire schema', () => {
    expect(Object.keys(COMMUNITY_EXAMPLE).sort()).toEqual(['box_version', 'claims', 'contributor', 'schema'])
    const ex = COMMUNITY_EXAMPLE as { claims: Record<string, unknown>[] }
    expect(Object.keys(ex.claims[0]!).sort()).toEqual([...CLAIM_FIELDS].sort())
    expect(ex.claims[0]!.scheme).toBe('dotted/1')
    for (const gone of ['line', 'verdict', 'basis', 'reason', 'applies_to', 'ranges', 'page_fetched', 'line_rule']) expect(ex.claims[0]).not.toHaveProperty(gone)
  })

  it('the identity example has the submission keys and one item with exactly the fields of the wire schema', () => {
    expect(Object.keys(COMMUNITY_IDENTITY_EXAMPLE).sort()).toEqual(['box_version', 'contributor', 'items', 'schema'])
    const ex = COMMUNITY_IDENTITY_EXAMPLE as { schema: string; items: Record<string, unknown>[] }
    expect(ex.schema).toBe('vedette.identity.v1')
    expect(Object.keys(ex.items[0]!).sort()).toEqual([...IDENTITY_FIELDS].sort())
    expect(Object.keys(ex.items[0]!.maps_to as object).sort()).toEqual(['kind', 'product', 'vendor'])
    for (const gone of ['version', 'device', 'reason', 'choice', 'activity_id', 'title']) expect(ex.items[0]).not.toHaveProperty(gone)
  })

  it('is shown as it would be sent', () => {
    render(<CommunityExample example={COMMUNITY_EXAMPLE} />)
    const shown = screen.getByTestId('community-example').textContent ?? ''
    expect(JSON.parse(shown)).toEqual(COMMUNITY_EXAMPLE)
    expect(screen.getByText('One submission with every field a real one has: one claim of a researched CVE.')).toBeInTheDocument()
    expect(screen.queryByTestId('community-identity-example')).toBeNull()
  })

  it('shows the identity example beside it, as it would be sent', () => {
    render(<CommunityExample example={COMMUNITY_EXAMPLE} identity={COMMUNITY_IDENTITY_EXAMPLE} />)
    expect(JSON.parse(screen.getByTestId('community-identity-example').textContent ?? '')).toEqual(COMMUNITY_IDENTITY_EXAMPLE)
  })

  it('PRIVACY.md and the Privacy screen describe what is sent in the same words', () => {
    const line = readFileSync(resolve(__dirname, '../../../../PRIVACY.md'), 'utf8').split('\n').find((l) => l.startsWith('| 17 | '))!
    const what = line.replace(/^\||\|$/g, '').split(/ \| /).map((c) => c.trim())[2]!.replaceAll('**', '')
    const screenText = (core as { privacy: { flow: Record<string, { what: string }> } }).privacy.flow['17']!.what
    expect(screenText).toBe(what)
    for (const part of ['the scheme they are written in', 'derived from nothing on the box', 'or the CVEs the box could not settle', 'which release line the box researched', "this box's own verdict",
      'what the page says of the versions it does not list', 'every release train its sources state',
      'where the box found that quote', "the record's page on www.cve.org", 'the software identifications your own AI made', 'stays on the box',
      'holds each new one another 72 hours', 'CISA KEV catalogue, CVE.org records and the NVD API', 'only to a program name your own AI has not answered for',
      'never as not affected']) expect(what).toContain(part)
  })
})
