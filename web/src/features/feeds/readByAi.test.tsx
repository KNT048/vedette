// Versions read by AI are labelled as such on the CVE page, with who read them and when, and the maker's page when that was read.
import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { esxiBrief } from './briefSamples'
import { BriefReadByAi } from './CveBriefSections'

const read = { model: 'claude-haiku', day: '2026-12-28', page: null, ranges: [{ vendor: 'quill', product: 'agentflow', versions: 'before 4.0' }] }

describe('versions read by AI', () => {
  it('carry the AI label and the versions, and no link for the record\'s own text', () => {
    render(<MemoryRouter><BriefReadByAi b={{ ...esxiBrief, read_by_ai: read }} /></MemoryRouter>)
    expect(screen.getByText('AI-generated · review before use')).toBeInTheDocument()
    expect(screen.getByText(/claude-haiku/)).toBeInTheDocument()
    expect(screen.getByText('before 4.0')).toBeInTheDocument()
    expect(screen.queryByRole('link')).toBeNull()
  })
  it('link the maker\'s page when that is what was read', () => {
    render(<MemoryRouter><BriefReadByAi b={{ ...esxiBrief, read_by_ai: { ...read, page: 'https://quill.example/security/2026-07' } }} /></MemoryRouter>)
    expect(screen.getByRole('link')).toHaveAttribute('href', 'https://quill.example/security/2026-07')
    expect(screen.getByText(/read that page/)).toBeInTheDocument()
  })
})
