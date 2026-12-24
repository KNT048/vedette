// A platform question answered with the box's answers: each answer shows what it decides before the click, the one the box's trusted
// evidence names is selected with that evidence (one click saves it), the save is a correction of the software line ({platform} alone,
// never the device's OS), and the dialog stays open on what really came of it, from the box's answer, with Undo ({} clears it).
import type { ReactNode } from 'react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router'
import { http, HttpResponse } from 'msw'
import { toast } from 'sonner'
import { server } from '@/test/server'
import { outcome } from '@/test/outcome'
import { expectNoA11yViolations, renderApp } from '@/test/render'
import { assetsStore } from '@/mocks/stores'
import { questions } from './modelMocks'
import { sessionStore } from '@/mocks/stores'
import { inputOf, LineInputDialog, linesOf } from './Possible'
import i18n from 'i18next'
import { choicesOf, closedBy, consequenceOf, decisionsOf, platformGroup, PlatformAskHost, PlatformSummary } from './PlatformQuestion'
import type { PossibleRow, UncheckedAnswer } from './types'

vi.mock('sonner', async (importOriginal) => ({ ...(await importOriginal<typeof import('sonner')>()), toast: { success: vi.fn(), error: vi.fn(), info: vi.fn(), warning: vi.fn() } }))

const AFFECTED = 'Affected: Vedette opens a finding of CVE-2026-123158 on OpenSSH.'
const ANOTHER = 'Not affected: CVE-2026-123158 affects only Alpine Linux, and the question closes. Vedette asks again if what it reads of OpenSSH changes (another port, another source).'
const EVIDENCE = 'The device states JUNOS 15.1R7.9 over SNMP.'
// the switch case: OpenSSH 6.9 read from a scan banner, a CVE of OpenSSH on Alpine only; the device states JUNOS over SNMP
const JUNOS: UncheckedAnswer[] = [
  ...['3.21', '3.22', '3.23'].map((b) => ({ label: `Alpine Linux ${b}`, platform: { is: `Alpine Linux ${b}` }, outcome: 'affected' as const, says: AFFECTED })),
  { label: 'Another system', platform: { not: ['alpine'] }, outcome: 'not_affected', says: ANOTHER, chosen: true, evidence: EVIDENCE },
]

const device = { id: 'a-switch', name: 'core-switch', ip: '192.0.2.10', kind: 'switch', added: true, ignored: false } as PossibleRow['device']
const row = (cve: string, over: Partial<PossibleRow> = {}): PossibleRow => ({
  id: `q-${cve}`, cve, kind: 'platform', device, software: { id: 'sw-ssh', name: 'OpenSSH', version: '6.9' }, severity: null, exploited: true,
  group: 'you', state: 'possible', undecided: { reason: 'platform_unknown' }, line: null, fixes: [], check: null, checkable: false, bulk: false,
  cause: 'version_needed', held: null, older_build: null, distro_pending: false, distro: null, deferred: null, choices: JUNOS, ...over,
})

function wrap(children: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } })
  return <QueryClientProvider client={qc}><MemoryRouter>{children}</MemoryRouter></QueryClientProvider>
}

/** What the box received on the line, answering each write with `answer` in turn (the last one again after that). */
function listen(...answers: Response[]) {
  const sent: { url: string; body: unknown }[] = []
  server.use(http.patch('*/api/v1/inventory/devices/:id/software/:sid', async ({ request }) => {
    sent.push({ url: new URL(request.url).pathname, body: await request.json() })
    return (answers.length > 1 ? answers.shift()! : answers[0]!).clone()
  }))
  return sent
}
/** The box's answer to a save: `previous` is what the line held before (null: none; 'none': no Undo offered, the key absent). */
const ok = (o = outcome({ devices: ['a-switch'], questions: { removed: 1 } }), changed = true, previous: { not?: string[]; is?: string } | null | 'none' = null) =>
  HttpResponse.json({ ok: true, changed, outcome: o, ...(changed && previous !== 'none' ? { previous } : {}) })

const open = async (rows: PossibleRow[]) => {
  const onClose = vi.fn()
  const r = render(wrap(<LineInputDialog l={linesOf(rows)[0]!} input="platform" onClose={onClose} />))
  return { dialog: await screen.findByRole('dialog', { name: 'Which system does OpenSSH 6.9 run on?' }), onClose, ...r }
}

describe('the answers of a platform question', () => {
  beforeEach(() => { sessionStore.set({ userId: 'u-op' }); for (const f of [toast.success, toast.warning, toast.error]) vi.mocked(f).mockClear() })

  it('a line whose CVE has the box\'s answers asks which system; one stored before them still offers "Another system"', () => {
    expect(inputOf(linesOf([row('CVE-2026-123158')])[0]!)).toBe('platform')
    expect(inputOf(linesOf([row('CVE-2026-123158', { choices: undefined })])[0]!)).toBe('system')
    // a build attribute NVD pins to a system, answered the same way
    expect(inputOf(linesOf([row('CVE-2026-9', { kind: 'not_comparable', undecided: { reason: 'attribute_unknown' } })])[0]!)).toBe('platform')
  })

  it('the branches of one system that decide alike are one choice with a release list; one that decides otherwise stays apart', () => {
    const t = i18n.getFixedT('en', 'findings')
    const rows = [row('CVE-2026-123158')]
    const c = choicesOf(JUNOS, rows)
    expect(c.map((x) => [x.label, x.answers.length, consequenceOf(t, x, rows).text, !!x.chosen])).toEqual([['Alpine Linux', 3, AFFECTED, false], ['Another system', 1, ANOTHER, true]])
    const mixed = choicesOf([{ ...JUNOS[0]!, outcome: 'not_affected', says: 'Not affected: fixed there.' }, JUNOS[1]!, JUNOS[3]!])
    expect(mixed.map((x) => x.label)).toEqual(['Alpine Linux 3.21', 'Alpine Linux 3.22', 'Another system'])
    // the rows asked with the same answers are answered together; another CVE's answers wait for its own turn
    const g = platformGroup([row('CVE-1'), row('CVE-2', { choices: [JUNOS[3]!] }), row('CVE-3')])!
    expect(g.rows.map((r) => r.cve)).toEqual(['CVE-1', 'CVE-3'])
  })

  it('the suggested answer is selected with what the box read; one click saves only the line\'s system, and the dialog says what came of it', async () => {
    const sent = listen(ok())
    const { dialog, onClose, container } = await open([row('CVE-2026-123158')])
    expect(dialog).toHaveTextContent('CVE-2026-123158 affects it only on Alpine Linux. Your answer is kept for this software on core-switch.')
    const another = within(dialog).getByRole('radio', { name: /^Another system/ })
    expect(another).toBeChecked()
    const [alpine, other] = within(dialog).getAllByTestId('platform-choice')
    expect(other).toHaveAttribute('data-chosen', 'true')
    expect(within(other!).getByText('Suggested')).toBeInTheDocument()
    expect(within(other!).getByTestId('platform-evidence')).toHaveTextContent(EVIDENCE)
    expect(another).toHaveAccessibleDescription(`${EVIDENCE}${ANOTHER}`)
    expect(alpine).toHaveTextContent(`Alpine Linux${AFFECTED}`)
    expect(within(dialog).getByRole('link', { name: 'CVE-2026-123158' })).toHaveAttribute('href', '/cve/CVE-2026-123158')
    expect(within(dialog).getByRole('link', { name: 'Change the OS of core-switch' })).toHaveAttribute('href', '/devices/a-switch#identity-edit-os')
    await expectNoA11yViolations(container)
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save answer' }))
    const result = await within(dialog).findByTestId('dialog-result')
    expect(result).toHaveTextContent(/^Saved: OpenSSH 6\.9 on core-switch runs on none of Alpine Linux\.$/)
    expect(sent).toEqual([{ url: '/api/v1/inventory/devices/a-switch/software/sw-ssh', body: { platform: { not: ['alpine'] } } }])
    expect(JSON.stringify(sent)).not.toContain('"os"')
    expect(within(dialog).getByRole('radio', { name: /^Another system/ })).toBeDisabled()
    expect(within(dialog).getByRole('button', { name: 'Done' })).toHaveFocus()
    await userEvent.click(within(dialog).getByRole('button', { name: 'Done' }))
    expect(onClose).toHaveBeenCalled()
    expect(vi.mocked(toast.success)).not.toHaveBeenCalled() // read in the dialog: not said again
  })

  it('a system of the CVE: its release is picked, and the result names the finding the box opened', async () => {
    const sent = listen(ok(outcome({ devices: ['a-switch'], opened: ['CVE-2026-123158'], questions: { removed: 1 } })))
    const { dialog } = await open([row('CVE-2026-123158')])
    await userEvent.click(within(dialog).getByRole('radio', { name: /^Alpine Linux/ }))
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save answer' }))
    expect(within(dialog).getByRole('alert')).toHaveTextContent('Choose the release it runs on.')
    expect(sent).toEqual([])
    await userEvent.selectOptions(within(dialog).getByRole('combobox', { name: 'Release of Alpine Linux' }), 'Alpine Linux 3.23')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save answer' }))
    expect(await within(dialog).findByTestId('dialog-result')).toHaveTextContent('Saved: OpenSSH 6.9 on core-switch runs on Alpine Linux 3.23. 1 new finding (CVE-2026-123158).')
    expect(within(dialog).getByTestId('dialog-result')).toHaveAttribute('data-tone', 'warn')
    expect(sent.map((s) => s.body)).toEqual([{ platform: { is: 'Alpine Linux 3.23' } }])
  })

  it('nothing suggested: Save asks for a choice first and sends nothing', async () => {
    const sent = listen(ok())
    const { dialog } = await open([row('CVE-2026-123158', { choices: JUNOS.map((a) => ({ ...a, chosen: undefined, evidence: undefined })) })])
    expect(within(dialog).queryByText('Suggested')).toBeNull()
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save answer' }))
    expect(within(dialog).getByRole('alert')).toHaveTextContent('Choose the system it runs on.')
    expect(sent).toEqual([])
  })

  it('Undo with no answer before clears the line\'s answer (replace with nothing) and says what came of that', async () => {
    const sent = listen(ok(), ok(outcome({ devices: ['a-switch'], questions: { asked_again: 1, open: 1, reason: 'which platform the device runs' } })))
    const { dialog } = await open([row('CVE-2026-123158')])
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save answer' }))
    await within(dialog).findByTestId('dialog-result')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Undo' }))
    await waitFor(() => expect(within(dialog).getByTestId('dialog-result')).toHaveTextContent(/^Answer removed: Vedette asks again which system OpenSSH 6\.9 on core-switch runs on\.$/))
    expect(sent.map((s) => s.body)).toEqual([{ platform: { not: ['alpine'] } }, { platform: { replace: true } }])
    expect(within(dialog).queryByRole('button', { name: 'Undo' })).toBeNull()
  })

  it('the line already said it: nothing changed, in words', async () => {
    listen(ok(outcome({ devices: ['a-switch'] }), false))
    const { dialog } = await open([row('CVE-2026-123158')])
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save answer' }))
    expect(await within(dialog).findByTestId('dialog-result')).toHaveTextContent('Nothing changed: OpenSSH 6.9 on core-switch already had this answer.')
    // nothing this dialog wrote, so nothing to take back (an Undo would remove an answer it did not give)
    expect(within(dialog).queryByRole('button', { name: 'Undo' })).toBeNull()
  })

  it('a refusal stays in the dialog with the box\'s words, and the answer can be sent again', async () => {
    listen(HttpResponse.json({ error: { code: 'bad_edit', message: 'This software is marked not installed: say what is installed before the system it runs on.' } }, { status: 400 }))
    const { dialog } = await open([row('CVE-2026-123158')])
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save answer' }))
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('This software is marked not installed: say what is installed before the system it runs on.')
    expect(within(dialog).getByRole('button', { name: 'Save answer' })).toBeEnabled()
  })

  it('a result left on screen when the line leaves the list is said as a toast, with Undo', async () => {
    listen(ok(outcome({ devices: ['a-switch'], closed: ['CVE-2026-1'], questions: { removed: 1 } })))
    const { dialog, unmount } = await open([row('CVE-2026-123158')])
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save answer' }))
    await within(dialog).findByTestId('dialog-result')
    unmount()
    const [text, opts] = vi.mocked(toast.success).mock.calls[0]!
    expect(text).toBe('Saved: OpenSSH 6.9 on core-switch runs on none of Alpine Linux. 1 finding closed (CVE-2026-1).')
    expect((opts as { action?: { label: string } }).action?.label).toBe('Undo')
  })

  it('on the device page the dialog stays open on the result after the line leaves the list, and the software line keeps the answer', async () => {
    const user = userEvent.setup()
    renderApp('/devices/a-sw02?tab=possible')
    const section = await screen.findByRole('region', { name: 'Maybe affected' }, { timeout: 5000 })
    await user.click(await within(section).findByRole('button', { name: /OpenSSH 6\.9/, expanded: false }, { timeout: 5000 }))
    await user.click(await within(section).findByRole('button', { name: 'Answer which system OpenSSH 6.9 runs on, on SW-ACCESS' }))
    const dialog = await screen.findByRole('dialog', { name: 'Which system does OpenSSH 6.9 run on?' })
    expect(within(dialog).getByRole('radio', { name: /^Another system/ })).toBeChecked()
    await user.click(within(dialog).getByRole('button', { name: 'Save answer' }))
    expect(await within(dialog).findByTestId('dialog-result', undefined, { timeout: 5000 })).toHaveTextContent(/^Saved: OpenSSH 6\.9 on SW-ACCESS runs on none of Alpine Linux\./)
    await waitFor(() => expect(within(section).queryByRole('button', { name: 'Answer which system OpenSSH 6.9 runs on, on SW-ACCESS' })).toBeNull(), { timeout: 5000 })
    expect(screen.getByRole('dialog', { name: 'Which system does OpenSSH 6.9 run on?' })).toBeInTheDocument()
    expect(questions.get().some((q) => q.id === 'fq-sw02-platform')).toBe(false)
    expect(assetsStore.get().find((a) => a.id === 'a-sw02')!.os?.value).toBe('FreeBSD') // the device's OS is never the answer
    await user.click(within(dialog).getByRole('button', { name: 'Undo' }))
    await waitFor(() => expect(within(dialog).getByTestId('dialog-result')).toHaveTextContent(/^Answer removed: /), { timeout: 5000 })
    expect(questions.get().some((q) => q.id === 'fq-sw02-platform')).toBe(true)
  })

  it('two CVEs answered together whose answers decide differently: each choice says what it decides for each, never one CVE\'s words for both', async () => {
    const unknown = (cve: string): UncheckedAnswer[] => JUNOS.map((a) => (a.platform?.is ? { ...a, outcome: 'unknown' as const, says: `Vedette has no version evidence to decide ${cve} there.` } : { ...a, says: `Not affected: ${cve} affects only Alpine Linux, and the question closes.` }))
    const rows = [row('CVE-2026-1'), row('CVE-2026-2', { choices: unknown('CVE-2026-2') })]
    const sent = listen(ok(outcome({ devices: ['a-switch'], opened: ['CVE-2026-1'], questions: { removed: 1, open: 1 } })))
    const { dialog } = await open(rows)
    const [alpine, other] = within(dialog).getAllByTestId('platform-says')
    // the CVEs by consequence, each group a CVE list (links to each CVE)
    expect(within(alpine!).getByTestId('platform-by-outcome')).toHaveTextContent(/^Affected, a finding opens:.*CVE-2026-1.*Still unknown, the question stays:.*CVE-2026-2/)
    expect(within(alpine!).getByRole('link', { name: 'CVE-2026-2' })).toHaveAttribute('href', '/cve/CVE-2026-2')
    expect(other).toHaveTextContent('Not affected: the questions of all 2 CVEs close.')
    expect(other).not.toHaveTextContent('CVE-2026-1')
    expect(within(dialog).getByTestId('platform-cves')).toHaveTextContent(/^Decides 2 CVEs: CVE-2026-1, CVE-2026-2 ·/)
    // Alpine closes only CVE-2026-1 (a finding opens); CVE-2026-2 stays asked, and the result does not hide it
    await userEvent.click(within(dialog).getByRole('radio', { name: /^Alpine Linux/ }))
    await userEvent.selectOptions(within(dialog).getByRole('combobox', { name: 'Release of Alpine Linux' }), 'Alpine Linux 3.23')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save answer' }))
    expect(await within(dialog).findByTestId('dialog-result')).toHaveTextContent(
      'Saved: OpenSSH 6.9 on core-switch runs on Alpine Linux 3.23. 1 new finding (CVE-2026-1). 1 CVE it decides still waits for an answer.')
    expect(sent.map((s) => s.body)).toEqual([{ platform: { is: 'Alpine Linux 3.23' } }])
    // the questions the answer closes are those the box said close, no more than the box says went
    const ds = decisionsOf(rows, { is: 'Alpine Linux 3.23' })
    expect(closedBy(ds, outcome({ questions: { removed: 1 } }))).toBe(1)
    expect(closedBy(ds, outcome({ questions: { removed: 0 } }))).toBe(0)
  })

  it('Undo puts back exactly the answer the line held before, never clearing another question\'s answer; none when the box offers none', async () => {
    const sent = listen(ok(undefined, true, { not: ['windows'] }), ok(outcome({ devices: ['a-switch'], questions: { asked_again: 1, open: 1, reason: 'which platform the device runs' } })))
    const { dialog } = await open([row('CVE-2026-123158')])
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save answer' }))
    await within(dialog).findByTestId('dialog-result')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Undo' }))
    await waitFor(() => expect(within(dialog).getByTestId('dialog-result')).toHaveTextContent(/^Answer taken back: OpenSSH 6\.9 on core-switch holds the answer it had before\./))
    expect(sent.map((s) => s.body)).toEqual([{ platform: { not: ['alpine'] } }, { platform: { not: ['windows'], replace: true } }])
    cleanup()
    // the answer before was set aside: the box gives no `previous`, so no Undo (Clear on the device page stays)
    listen(ok(undefined, true, 'none'))
    const second = await open([row('CVE-2026-123158')])
    await userEvent.click(within(second.dialog).getByRole('button', { name: 'Save answer' }))
    await within(second.dialog).findByTestId('dialog-result')
    expect(within(second.dialog).queryByRole('button', { name: 'Undo' })).toBeNull()
  })

  it('from a CVE\'s drawer the question lists every CVE of the line the answer decides, as the line\'s button does', async () => {
    const alpineOnly: UncheckedAnswer[] = [{ label: 'Alpine Linux', platform: { is: 'Alpine Linux' }, outcome: 'affected', says: 'Affected.' }, { ...JUNOS[3]!, chosen: false, evidence: undefined }]
    const rows = [row('CVE-2026-1'), row('CVE-2026-2'), row('CVE-2026-3'), row('CVE-2026-4', { choices: alpineOnly }),
      row('CVE-2026-9', { software: { id: 'sw-other', name: 'nginx', version: '1.2' } })]
    render(wrap(<PlatformAskHost rows={rows}><PlatformSummary r={rows[1]!} can /></PlatformAskHost>))
    await userEvent.click(screen.getByRole('button', { name: /Answer which system OpenSSH 6\.9 runs on/ }))
    const dialog = await screen.findByRole('dialog', { name: 'Which system does OpenSSH 6.9 run on?' })
    // "Another system" (suggested) also settles CVE-2026-4, asked with other answers; the nginx line is another line
    expect(within(dialog).getByTestId('platform-cves')).toHaveTextContent(/^Decides 4 CVEs: CVE-2026-1, CVE-2026-2, CVE-2026-3, CVE-2026-4 ·/)
    await userEvent.click(within(dialog).getByRole('radio', { name: /^Alpine Linux/ }))
    expect(within(dialog).getByTestId('platform-cves')).toHaveTextContent(/^Decides 3 CVEs: CVE-2026-1, CVE-2026-2, CVE-2026-3 ·/)
  })

  it('the result names neither every other question of the device nor, after Undo, the question it asks again as a new one', async () => {
    // the box reports the question an Undo brings back as asked anew (the question that went comes back with a new row)
    listen(ok(outcome({ devices: ['a-switch'], questions: { removed: 1, open: 36 } })), ok(outcome({ devices: ['a-switch'], questions: { added: 1, open: 37, reason: 'which platform the device runs' } })))
    const { dialog } = await open([row('CVE-2026-123158')])
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save answer' }))
    expect(await within(dialog).findByTestId('dialog-result')).toHaveTextContent(/^Saved: OpenSSH 6\.9 on core-switch runs on none of Alpine Linux\.$/)
    await userEvent.click(within(dialog).getByRole('button', { name: 'Undo' }))
    await waitFor(() => expect(within(dialog).getByTestId('dialog-result')).toHaveTextContent(/^Answer removed: Vedette asks again which system OpenSSH 6\.9 on core-switch runs on\.$/))
  })
})
