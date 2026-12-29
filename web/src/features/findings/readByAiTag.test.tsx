// A finding whose affected versions were read by AI says so wherever its row is drawn.
import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import { ReadByAiTag } from './parts'

describe('the Read by AI chip', () => {
  it('names the source on hover, counts on a block of fixes, and shows nothing for none', () => {
    render(<><ReadByAiTag /><ReadByAiTag count={2} /><span data-testid="none"><ReadByAiTag count={0} /></span></>)
    expect(screen.getByText('Read by AI').closest('[title]')).toHaveAttribute('title', expect.stringContaining('read by AI from the CVE'))
    expect(screen.getByText('2 read by AI')).toBeInTheDocument()
    expect(screen.getByTestId('none')).toBeEmptyDOMElement()
  })
})
