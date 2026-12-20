// A device page names where each value came from in words: every source the API can send has its label, so no raw code ("ask") is
// ever shown. The Go side (modules/inventory TestObsSource_TheAPIEnumHoldsEverySourceTheDatabaseKeeps) holds the API enum to every
// source the database keeps; here every value of that enum renders its words.
import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import common from '../../locales/en/common.json'
import { ObsSource } from '@/features/inventory/contract'
import { SourceBadge } from './SourceBadge'

const labels = common.source as Record<string, string>

describe('every source the API sends has words', () => {
  for (const source of ObsSource.options) {
    it(`${source} reads as its label`, () => {
      const label = labels[source]
      expect(label?.trim()).toBeTruthy()
      render(<SourceBadge source={source} confidence={0.9} />)
      expect(screen.getByText(label!)).toBeInTheDocument()
    })
  }

  it('the firmware read is named in words', () => {
    render(<SourceBadge source="ask" confidence={0.9} />)
    expect(screen.getByText('Firmware read')).toBeInTheDocument()
    expect(screen.queryByText('ask')).not.toBeInTheDocument()
  })
})
