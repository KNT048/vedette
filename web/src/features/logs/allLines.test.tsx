// All lines: a source, host or program in a row narrows the list; a row opens the whole line.
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { renderApp, expectNoA11yViolations } from '@/test/render'
import { server } from '@/test/server'

vi.setConfig({ testTimeout: 30_000 })
afterEach(() => { server.events.removeAllListeners(); vi.restoreAllMocks() })

const line = '<38>Nov 13 10:00:00 gw-01 sshd[411]: Failed password for root from 198.51.100.7'
const event = { id: 'le-1', ts: '2026-11-13T10:00:00Z', source_id: 'ls-fw', source_name: 'Edge firewall', line, host: 'gw-01', app: 'sshd', message: 'Failed password for root from 198.51.100.7' }

async function open() {
  const asked: URLSearchParams[] = []
  server.use(http.get('*/logs/events', ({ request }) => { asked.push(new URL(request.url).searchParams); return HttpResponse.json({ events: [event], total: 1, next_cursor: null }) }))
  const u = userEvent.setup()
  renderApp('/logs?view=events')
  const table = await screen.findByRole('table', { name: 'Log events' })
  return { u, table: within(table), asked }
}
const drawer = () => screen.queryByRole('dialog', { name: 'Log line' })

describe('logs: all lines', () => {
  it('pressing the source filters to it, and only does that', async () => {
    const { u, table, asked } = await open()
    await u.click(table.getByRole('button', { name: 'Show only lines from Edge firewall' }))
    await waitFor(() => expect(asked.at(-1)!.get('source')).toBe('ls-fw'))
    expect(drawer()).toBeNull()
  })

  it.each([['Search for host gw-01', 'gw-01'], ['Search for program sshd', 'sshd']])('%s puts it in the search, and only does that', async (name, term) => {
    const { u, table, asked } = await open()
    await u.click(table.getByRole('button', { name }))
    await waitFor(() => expect(asked.at(-1)!.get('q')).toBe(term))
    expect(screen.getByRole('searchbox', { name: 'Keyword' })).toHaveValue(term)
    expect(drawer()).toBeNull()
  })

  it('a row opens the whole stored line, with Copy', async () => {
    const { u, table } = await open()
    const copied = vi.fn(() => Promise.resolve())
    Object.defineProperty(navigator, 'clipboard', { value: { writeText: copied }, configurable: true })
    await u.click(table.getByText(/Failed password/))
    const d = within(await screen.findByRole('dialog', { name: 'Log line' }))
    expect(d.getByTestId('stored-line')).toHaveTextContent(line)
    expect(d.getByText('Edge firewall')).toBeInTheDocument()
    expect(d.getByText('gw-01')).toBeInTheDocument()
    await expectNoA11yViolations()
    await u.click(d.getByRole('button', { name: 'Copy' }))
    expect(copied).toHaveBeenCalledWith(line)
    await u.click(d.getByRole('button', { name: 'Close' }))
    await waitFor(() => expect(drawer()).toBeNull())
  })

  it('Copy works where the browser has no clipboard (plain http)', async () => {
    const { u, table } = await open()
    const was = Object.getOwnPropertyDescriptor(navigator, 'clipboard')
    Object.defineProperty(navigator, 'clipboard', { value: undefined, configurable: true })
    const got: string[] = []
    document.execCommand = () => {
      const e = new Event('copy', { cancelable: true }) as ClipboardEvent
      Object.defineProperty(e, 'clipboardData', { value: { setData: (_: string, v: string) => got.push(v) } })
      return document.dispatchEvent(e) || true
    }
    try {
      await u.click(table.getByText(/Failed password/))
      const d = within(await screen.findByRole('dialog', { name: 'Log line' }))
      await u.click(d.getByRole('button', { name: 'Copy' }))
      expect(got).toEqual([line])
    } finally {
      delete (document as { execCommand?: unknown }).execCommand
      if (was) Object.defineProperty(navigator, 'clipboard', was)
      else delete (navigator as { clipboard?: unknown }).clipboard
    }
  })

  it('the keyboard opens a line from its time', async () => {
    const { u, table } = await open()
    table.getByRole('button', { name: /^Open the line of / }).focus()
    await u.keyboard('{Enter}')
    expect(await screen.findByRole('dialog', { name: 'Log line' })).toBeInTheDocument()
  })

  it('a click that ends a text selection neither filters nor opens', async () => {
    const { u, table, asked } = await open()
    const before = asked.length
    vi.spyOn(window, 'getSelection').mockReturnValue({ toString: () => 'sshd', anchorNode: null } as unknown as Selection)
    await u.click(table.getByRole('button', { name: 'Search for program sshd' }))
    await u.click(table.getByText(/Failed password/))
    expect(drawer()).toBeNull()
    expect(screen.getByRole('searchbox', { name: 'Keyword' })).toHaveValue('')
    expect(asked).toHaveLength(before)
  })

  it('says how old the lines are and reads them again on request', async () => {
    const { u, asked } = await open()
    const before = asked.length
    expect(screen.getByText('Updated just now')).toBeInTheDocument()
    await u.click(screen.getByRole('button', { name: 'Refresh this list' }))
    await waitFor(() => expect(asked).toHaveLength(before + 1))
  })
})
