// A CVE that affects a product only on some systems is answered with "Another system": each CVE of the line that waits on the
// system is recorded not affected with the person's reason (the note starts with what the device reports, a fact, never a claim),
// the device's own system is never changed, and the dialog says what was recorded (all, part with the reason, or nothing and why).
import type { ReactNode } from 'react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router'
import { http, HttpResponse } from 'msw'
import { toast } from 'sonner'
import { server } from '@/test/server'
import { sessionStore } from '@/mocks/stores'
import { inputOf, LineInputDialog, linesOf } from './Possible'
import type { PossibleRow } from './types'

vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn(), info: vi.fn(), warning: vi.fn() } }))

const device = { id: 'a-switch', name: 'core-switch', ip: '192.0.2.10', kind: 'switch', added: true, ignored: false } as PossibleRow['device']
const row = (cve: string, over: Partial<PossibleRow> = {}): PossibleRow => ({
  id: `q-${cve}`, cve, kind: 'platform', device, software: { id: 'sw-ssh', name: 'OpenSSH', version: '6.9' }, severity: null, exploited: true,
  group: 'you', state: 'possible', undecided: { reason: 'platform_unknown' }, line: null, fixes: [], check: null, checkable: false, bulk: false,
  cause: 'version_needed', held: null, older_build: null, distro_pending: false, distro: null, deferred: null, ...over,
})

function wrap(children: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } })
  return <QueryClientProvider client={qc}><MemoryRouter>{children}</MemoryRouter></QueryClientProvider>
}

/** The answers the box received, and anything else written meanwhile (a change of the device must not happen). */
function listen(fail: Record<string, Response> = {}, os: { value: string; source: string } | null = { value: 'JUNOS 15.1R7.9', source: 'snmp' }) {
  const answers: { id: string; body: { answer: string; note: string } }[] = []
  const other: string[] = []
  server.use(
    http.get('*/api/v1/inventory/devices/:id', () => HttpResponse.json({ asset: { id: 'a-switch', os: os && { ...os, confidence: 0.9, seen_at: '2026-12-01T00:00:00Z' } } })),
    http.post('*/api/v1/findings/questions/:id/answer', async ({ params, request }) => {
      const id = String(params.id)
      if (fail[id]) return fail[id]
      answers.push({ id, body: await request.json() as { answer: string; note: string } })
      return HttpResponse.json({ finding: null })
    }),
    http.patch('*/api/v1/*', ({ request }) => { other.push(request.url); return HttpResponse.json({}) }),
  )
  return { answers, other }
}

describe('Another system', () => {
  beforeEach(() => { sessionStore.set({ userId: 'u-op' }); for (const f of [toast.success, toast.warning, toast.error]) vi.mocked(f).mockClear() })

  it('a line whose CVEs wait on the system offers it; the version still asks for the version; AI proposals alone offer nothing', () => {
    expect(inputOf(linesOf([row('CVE-2026-1')])[0]!)).toBe('system')
    expect(inputOf(linesOf([row('CVE-2026-0', { state: 'proposal', kind: 'version_needed', undecided: { reason: 'no_version' } }), row('CVE-2026-1')])[0]!)).toBe('system')
    expect(inputOf(linesOf([row('CVE-2026-2', { kind: 'version_needed', undecided: { reason: 'no_version' } })])[0]!)).toBe('version')
    expect(inputOf(linesOf([row('CVE-2026-3', { state: 'proposal' })])[0]!)).toBeNull()
  })

  it('records every CVE of the line not affected with the note from the evidence, and says so from the answers', async () => {
    const seen = listen()
    const l = linesOf([row('CVE-2026-123158', { undecided: { reason: 'platform_unknown', text: 'OpenSSH on musl-based systems such as Alpine Linux' } }), row('CVE-2026-2'),
      row('CVE-2026-3', { state: 'proposal' })])[0]!
    const onClose = vi.fn()
    render(wrap(<LineInputDialog l={l} input="system" onClose={onClose} />))
    const dialog = await screen.findByRole('dialog', { name: 'core-switch runs another system' })
    expect(dialog).toHaveTextContent("Records that these 2 CVEs don't affect OpenSSH 6.9 here, because this device runs a system they don't affect.")
    // why Vedette asks, the record's own words, each CVE's page (the systems it affects) and the device's page, never a field for the system
    const evidence = within(dialog).getByTestId('another-system-evidence')
    expect(evidence).toHaveTextContent('OpenSSH on musl-based systems such as Alpine Linux')
    expect(within(evidence).getByRole('link', { name: 'CVE-2026-123158' })).toHaveAttribute('href', '/cve/CVE-2026-123158')
    expect(evidence).toHaveTextContent("Check each CVE's page for the systems it affects.")
    expect(within(dialog).getByRole('link', { name: 'See the system core-switch reports' })).toHaveAttribute('href', '/devices/a-switch#overview')
    expect(within(dialog).queryByLabelText('Operating system')).toBeNull()
    // the note starts with a fact only; for an exploited CVE the person's own reason is required
    const note = within(dialog).getByRole('textbox', { name: /Reason/ })
    expect(note).toHaveValue('The device reports JUNOS 15.1R7.9 (SNMP).')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Record not affected' }))
    expect(await within(dialog).findByText("Say why the CVE does not apply here: what the device reports is not a reason on its own.")).toBeInTheDocument()
    expect(seen.answers).toEqual([])
    await userEvent.type(note, ' The switch runs Junos, not a musl-based Linux.')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Record not affected' }))
    await waitFor(() => expect(onClose).toHaveBeenCalled())
    expect(seen.answers.map((a) => [a.id, a.body.answer])).toEqual([['q-CVE-2026-123158', 'not_affected'], ['q-CVE-2026-2', 'not_affected']]) // the AI proposal is not answered here
    expect(seen.answers[0]!.body.note).toBe('The device reports JUNOS 15.1R7.9 (SNMP). The switch runs Junos, not a musl-based Linux.')
    expect(seen.other).toEqual([])
    expect(vi.mocked(toast.success).mock.calls[0]![0]).toBe("Recorded: 2 CVEs (CVE-2026-123158, CVE-2026-2) don't affect OpenSSH 6.9 on core-switch.")
  })

  it('a part the box refused: the dialog stays open on what was recorded and why the rest was not', async () => {
    listen({ 'q-CVE-2026-2': HttpResponse.json({ error: { code: 'answered', message: 'This question was already answered.' } }, { status: 409 }) })
    const onClose = vi.fn()
    render(wrap(<LineInputDialog l={linesOf([row('CVE-2026-1', { exploited: false }), row('CVE-2026-2', { exploited: false })])[0]!} input="system" onClose={onClose} />))
    await userEvent.click(await screen.findByRole('button', { name: 'Record not affected' })) // not exploited: the device's words may stand as the note
    const result = await screen.findByTestId('dialog-result')
    expect(result).toHaveTextContent('Recorded for 1 of 2 CVEs. Not recorded: CVE-2026-2: This question was already answered.')
    expect(result).toHaveAttribute('data-tone', 'warn')
    expect(onClose).not.toHaveBeenCalled()
    expect(vi.mocked(toast.success)).not.toHaveBeenCalled()
    expect(screen.getByRole('button', { name: 'Done' })).toHaveFocus()
    await userEvent.click(screen.getByRole('button', { name: 'Done' }))
    expect(onClose).toHaveBeenCalled()
    expect(vi.mocked(toast.warning)).not.toHaveBeenCalled() // read in the dialog: not said again
  })

  it('a part result left on screen when the line leaves the list is said as a toast', async () => {
    listen({ 'q-CVE-2026-2': HttpResponse.json({ error: { code: 'answered', message: 'This question was already answered.' } }, { status: 409 }) })
    const { unmount } = render(wrap(<LineInputDialog l={linesOf([row('CVE-2026-1', { exploited: false }), row('CVE-2026-2', { exploited: false })])[0]!} input="system" onClose={vi.fn()} />))
    await userEvent.click(await screen.findByRole('button', { name: 'Record not affected' }))
    await screen.findByTestId('dialog-result')
    unmount()
    expect(vi.mocked(toast.warning).mock.calls[0]![0]).toBe('Recorded for 1 of 2 CVEs. Not recorded: CVE-2026-2: This question was already answered.')
  })

  it('a device that reports no system: the note is empty, the reason is the person\'s', async () => {
    listen({}, null)
    render(wrap(<LineInputDialog l={linesOf([row('CVE-2026-1')])[0]!} input="system" onClose={vi.fn()} />))
    const note = await screen.findByRole('textbox', { name: /Reason/ })
    expect(note).toHaveValue('')
    expect(note).toHaveAttribute('placeholder', 'Why this CVE does not apply')
  })

  it('Undo takes each answer back and says how many came back and why any did not', async () => {
    listen()
    server.use(http.post('*/api/v1/findings/questions/:id/unanswer', ({ params }) => (params.id === 'q-CVE-2026-2'
      ? HttpResponse.json({ error: { code: 'not_answered', message: 'This question is open already.' } }, { status: 409 }) : HttpResponse.json({ id: String(params.id) }))))
    render(wrap(<LineInputDialog l={linesOf([row('CVE-2026-1', { exploited: false }), row('CVE-2026-2', { exploited: false })])[0]!} input="system" onClose={vi.fn()} />))
    await userEvent.click(await screen.findByRole('button', { name: 'Record not affected' }))
    await waitFor(() => expect(vi.mocked(toast.success)).toHaveBeenCalled())
    const action = (vi.mocked(toast.success).mock.calls[0]![1] as unknown as { action: { onClick: () => void } }).action
    action.onClick()
    await waitFor(() => expect(vi.mocked(toast.warning)).toHaveBeenCalledWith('Asked again: 1; could not undo: 1 (This question is open already.).', expect.anything()))
  })

  it('nothing recorded (the box did not answer): the field says why and the form can be sent again', async () => {
    listen({ 'q-CVE-2026-1': HttpResponse.error() })
    render(wrap(<LineInputDialog l={linesOf([row('CVE-2026-1', { exploited: false })])[0]!} input="system" onClose={vi.fn()} />))
    await userEvent.click(await screen.findByRole('button', { name: 'Record not affected' }))
    expect(await screen.findByText('The box did not answer. Check the connection to it and try again.')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Record not affected' })).toBeEnabled()
    expect(vi.mocked(toast.success)).not.toHaveBeenCalled()
  })
})
