// A reading from the shared research feed whose quote the feed's maintainer read on the page by eye (quote_check person) says so in
// Review AI answers, never "quote checked" (the box did not read that page) and never "quote not found".
import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import { EvidenceLine } from './ReviewTab'
import type { PossibleRow } from './types'

const rowWith = (quoteCheck: string) => ({
  check: {
    quote: 'All 7.2.1 releases before 7.2.1-69057-6 are affected.',
    sources: [],
    reading: { research: { layer: 'quick', quote_check: quoteCheck, tokens: 0, detail: { mode: 'community', steps: [], fetch: { pages: 0 } } } },
  },
}) as unknown as PossibleRow

describe('Review AI answers: a quote the feed\'s maintainer read', () => {
  it('says the maintainer read it on the page', () => {
    render(<EvidenceLine row={rowWith('person')} />)
    const line = screen.getByTestId('review-evidence')
    expect(line).toHaveTextContent("the feed's maintainer read this quote on the page")
    expect(line).not.toHaveTextContent('quote checked')
    expect(line).not.toHaveTextContent('quote not found')
  })
  it('a quote the box read itself still reads as checked', () => {
    render(<EvidenceLine row={rowWith('live')} />)
    expect(screen.getByTestId('review-evidence')).toHaveTextContent('quote checked')
  })
})
