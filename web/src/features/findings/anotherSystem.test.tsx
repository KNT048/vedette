// A CVE that affects a product only on some systems is answered with "Another system": each CVE of the line that waits on the
// system is recorded not affected with a note written from why Vedette asked, the device's own system is never changed, and the
// dialog says what was recorded (all, part with the reason, or nothing and why).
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

vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn(), info: vi.fn() } }))

const device = { id: 'a-switch', name: 'core-switch', ip: '192.0.2.10', kind: 'switch', added: true, ignored: false } as PossibleRow['device']
const row = (cve: string, over: Partial<PossibleRow> = {}): PossibleRow => ({
  id: `q-${cve}`, cve, kind: 'platform', device, software: { id: 'sw-ssh', name: 'OpenSSH', version: '6.9' }, severity: null, exploited: true,
  state: 'possible', undecided: { reason: 'platform_unknown' }, line: null, fixes: [], check: null, checkable: false, bulk: false,
  cause: 'version_needed', held: null, older_build: null, distro_pending: false, deferred: null, ...over,
})

function wrap(children: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } })
  return <QueryClientProvider client={qc}><MemoryRouter>{children}</MemoryRouter></QueryClientProvider>
}

/** The answers the box received, and anything else written meanwhile (a change of the device must not happen). */
function listen(fail: Record<string, Response> = {}) {
  const answers: { id: string; body: { answer: string; note: string } }[] = []
  const other: string[] = []
  server.use(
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
  beforeEach(() => { sessionStore.set({ userId: 'u-op' }); vi.mocked(toast.success).mockClear() })

  it('a line whose CVEs wait on the system offers it; the version still asks for the version', () => {
    expect(inputOf(linesOf([row('CVE-2026-1')])[0]!)).toBe('system')
    expect(inputOf(linesOf([row('CVE-2026-2', { kind: 'version_needed', undecided: { reason: 'no_version' } })])[0]!)).toBe('version')
  })

  it('records every CVE of the line not affected with the note from the evidence, and says so from the answers', async () => {
    const seen = listen()
    const l = linesOf([row('CVE-2026-123158', { undecided: { reason: 'platform_unknown', text: 'OpenSSH on musl-based systems such as Alpine Linux' } }), row('CVE-2026-2'),
      row('CVE-2026-3', { state: 'proposal' })])[0]!
    const onClose = vi.fn()
    render(wrap(<LineInputDialog l={l} input="system" onClose={onClose} />))
    const dialog = screen.getByRole('dialog', { name: 'core-switch runs another system' })
    // why Vedette asks, the record's own words, and the device's page (the system it reports), never a field for the system
    expect(within(dialog).getByTestId('another-system-evidence')).toHaveTextContent('OpenSSH on musl-based systems such as Alpine Linux')
    expect(within(dialog).getByRole('link', { name: 'See the system core-switch reports' })).toHaveAttribute('href', '/devices/a-switch#overview')
    expect(within(dialog).queryByLabelText('Operating system')).toBeNull()
    const note = within(dialog).getByRole('textbox', { name: /Reason/ })
    expect(note).toHaveValue("core-switch runs a system these CVEs don't affect. Vedette asked because: It affects OpenSSH only on some systems, and no source Vedette reads states whether this device's system is one of them. “OpenSSH on musl-based systems such as Alpine Linux”")
    await userEvent.click(within(dialog).getByRole('button', { name: 'Record not affected' }))
    await waitFor(() => expect(onClose).toHaveBeenCalled())
    expect(seen.answers.map((a) => [a.id, a.body.answer])).toEqual([['q-CVE-2026-123158', 'not_affected'], ['q-CVE-2026-2', 'not_affected']]) // the AI proposal is not answered here
    expect(seen.answers[0]!.body.note).toBe((note as HTMLTextAreaElement).value)
    expect(seen.other).toEqual([])
    expect(vi.mocked(toast.success).mock.calls[0]![0]).toBe("Recorded: 2 CVEs (CVE-2026-123158, CVE-2026-2) don't affect OpenSSH 6.9 on core-switch.")
  })

  it('a part the box refused: the dialog stays open on what was recorded and why the rest was not', async () => {
    listen({ 'q-CVE-2026-2': HttpResponse.json({ error: { code: 'answered', message: 'This question was already answered.' } }, { status: 409 }) })
    const onClose = vi.fn()
    render(wrap(<LineInputDialog l={linesOf([row('CVE-2026-1'), row('CVE-2026-2')])[0]!} input="system" onClose={onClose} />))
    await userEvent.click(screen.getByRole('button', { name: 'Record not affected' }))
    const result = await screen.findByTestId('dialog-result')
    expect(result).toHaveTextContent('Recorded for 1 of 2 CVEs. Not recorded: CVE-2026-2: This question was already answered.')
    expect(result).toHaveAttribute('data-tone', 'warn')
    expect(onClose).not.toHaveBeenCalled()
    expect(vi.mocked(toast.success)).not.toHaveBeenCalled()
    await userEvent.click(screen.getByRole('button', { name: 'Done' }))
    expect(onClose).toHaveBeenCalled()
  })

  it('nothing recorded (the box did not answer): the field says why and the form can be sent again', async () => {
    listen({ 'q-CVE-2026-1': HttpResponse.error() })
    render(wrap(<LineInputDialog l={linesOf([row('CVE-2026-1')])[0]!} input="system" onClose={vi.fn()} />))
    await userEvent.click(screen.getByRole('button', { name: 'Record not affected' }))
    expect(await screen.findByText('The box did not answer. Check the connection to it and try again.')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Record not affected' })).toBeEnabled()
    expect(vi.mocked(toast.success)).not.toHaveBeenCalled()
  })
})
