import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { Counter } from './Counter'

describe('Counter', () => {
  it('writes a count with thousands separators, like every other number', () => {
    render(<Counter count={1245} label="to review" />)
    expect(screen.getByText('1,245')).toBeInTheDocument()
  })
  it('cuts only a count past 9,999', () => {
    render(<Counter count={12000} />)
    expect(screen.getByText('9,999+')).toBeInTheDocument()
  })
  it('shows nothing for zero', () => {
    const { container } = render(<Counter count={0} />)
    expect(container).toBeEmptyDOMElement()
  })
})
