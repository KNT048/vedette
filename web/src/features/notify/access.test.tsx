// Incidents of what people and devices did (kind access): the list's two parts, the question card, the steps and their lines.
import { beforeEach, describe, expect, it } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { renderApp, expectNoA11yViolations } from '@/test/render'
import { server } from '@/test/server'
import { seedAccessIncidents } from './mocks'
import type { IncidentStep } from './types'

beforeEach(() => { localStorage.removeItem('vedette.incidents.allKindsHidden'); seedAccessIncidents() })

const open = async (id: string, role?: 'viewer') => {
  renderApp(`/incidents/${id}`, role ? { role } : undefined)
  await screen.findByRole('heading', { level: 1 })
}
const card = () => screen.getByRole('region', { name: 'Question for you' })

describe('notify: incidents of sign-ins and changes', () => {
  it('the list puts what needs a person first, and names who and from where', async () => {
    renderApp('/incidents')
    const table = await screen.findByRole('table', { name: 'Incidents' })
    const text = table.textContent ?? ''
    expect(text.indexOf('Needs you now')).toBeGreaterThanOrEqual(0)
    expect(text.indexOf('Check when you can')).toBeGreaterThan(text.indexOf('it-admin signed in to FW-HQ'))
    // the question makes a medium incident one that needs you; a medium one without a question waits
    expect(text.indexOf('Your sign-in page on FW-HQ')).toBeGreaterThan(text.indexOf('Check when you can'))
    // what the title already says is not repeated under it; the address of the scanning computer is not in its title
    expect(within(table).getByText('192.168.10.105')).toBeInTheDocument()
    expect(within(table).queryByText('it-admin · 198.51.100.77')).not.toBeInTheDocument()
    expect(within(table).getAllByText('Question for you').length).toBeGreaterThan(0)
    expect(screen.getByRole('radio', { name: /^Sign-ins and changes/ })).toBeInTheDocument()
  })

  it('access incidents on one device keep their own rows', async () => {
    renderApp('/incidents')
    const table = await screen.findByRole('table', { name: 'Incidents' })
    expect(within(table).getByRole('link', { name: /added an administrator/ })).toBeInTheDocument()
    expect(within(table).getByRole('link', { name: /it-admin signed in to FW-HQ/ })).toBeInTheDocument()
  })

  it('the page asks the question with what each answer does, and shows what to do', async () => {
    await open('in-acc-admin')
    const c = card()
    expect(within(c).getByRole('heading', { name: 'Was this you or your IT provider?' })).toBeInTheDocument()
    for (const name of ['Yes, it was us', 'No, it was not us', 'Not sure']) expect(within(c).getByRole('button', { name })).toBeEnabled()
    expect(c).toHaveTextContent('The question stays open')
    expect(screen.getByRole('region', { name: 'Do this' })).toHaveTextContent('If this was not you: change the password of it-admin now.')
    expect(screen.getByRole('region', { name: 'Why it matters' })).toBeInTheDocument()
    await expectNoA11yViolations()
  })

  it('yes asks what not to ask about again, and sends what was seen', async () => {
    let sent: unknown
    server.use(http.post('*/api/v1/notify/incidents/:id/answer', async ({ request }) => { sent = await request.clone().json(); return undefined }))
    await open('in-acc-admin')
    await userEvent.click(within(card()).getByRole('button', { name: 'Yes, it was us' }))
    const dialog = await screen.findByRole('dialog')
    expect(within(dialog).getByRole('radio', { name: /from 198\.51\.100\.77/ })).toBeChecked()
    await userEvent.click(within(dialog).getByRole('radio', { name: /from any address/ }))
    await userEvent.click(within(dialog).getByRole('button', { name: 'Yes, it was us' }))
    expect(await screen.findByText(/answered that it was you/)).toBeInTheDocument()
    expect(sent).toEqual({ answer: 'yes', remember: 'account', seen_rev: 2 })
    expect(screen.queryByRole('region', { name: 'Question for you' })).not.toBeInTheDocument()
  })

  it.each([
    ['a serious sign-in and nothing else', 'in-acc-admin', 'Yes, it was us', 'It stays open: this sign-in is serious, so resolve it yourself after a look.'],
    ['a serious scan and nothing else', 'in-acc-scan', 'Yes, it is meant to', 'It stays open: this is serious, so resolve it yourself after a look at that computer.'],
  ])('%s: the card says before and after why a yes leaves it open, and offers nothing to remember', async (_, id, yes, why) => {
    seedAccessIncidents((l) => l.map((x) => (x.id === id ? { ...x, severity: 'high' } : x)))
    await open(id)
    expect(card()).toHaveTextContent(why)
    await userEvent.click(within(card()).getByRole('button', { name: yes }))
    const dialog = await screen.findByRole('dialog')
    expect(dialog).toHaveTextContent(why)
    expect(within(dialog).queryByRole('radio')).not.toBeInTheDocument()
    await userEvent.click(within(dialog).getByRole('button', { name: yes }))
    await waitFor(() => expect(screen.queryByRole('region', { name: 'Question for you' })).not.toBeInTheDocument())
    expect(screen.getAllByText(/It stays open/)).toHaveLength(1)
  })

  it('a medium sign-in with another serious step stays open for that, and can still be remembered', async () => {
    seedAccessIncidents((l) => l.map((x) => (x.id === 'in-acc-admin'
      ? { ...x, steps: [...x.steps!, { ...x.steps![0]!, key: 'more', type: 'settings_changed', level: 'medium', text: 'it-admin changed DNS' }] }
      : x)))
    await open('in-acc-admin')
    expect(card()).toHaveTextContent('It stays open: this question is only about it-admin from 198.51.100.77, and other serious things happened in it.')
    await userEvent.click(within(card()).getByRole('button', { name: 'Yes, it was us' }))
    expect(within(await screen.findByRole('dialog')).getAllByRole('radio')).toHaveLength(3)
  })

  it.each([
    ['another account', { account: 'bob' }, true],
    ['the same account written with its domain', { account: 'OFFICE\\IT-Admin' }, false],
  ])('a second serious sign-in of %s', async (_, other, stays) => {
    seedAccessIncidents((l) => l.map((x) => (x.id === 'in-acc-admin' ? { ...x, steps: [...x.steps!, { ...x.steps![0]!, key: 'more', ...other }] } : x)))
    await open('in-acc-admin')
    expect(card()).toHaveTextContent(stays ? 'only about it-admin from 198.51.100.77' : 'Closes this incident.')
  })

  it('the group headings count the rows the search leaves', async () => {
    renderApp('/incidents')
    const table = await screen.findByRole('table', { name: 'Incidents' })
    await userEvent.type(screen.getByRole('searchbox'), 'it-admin signed in to FW-HQ')
    await waitFor(() => expect(table).not.toHaveTextContent('Check when you can'))
    expect(table).toHaveTextContent('Needs you now (1)')
  })

  it('after No the page says what to do now', async () => {
    await open('in-acc-admin')
    await userEvent.click(within(card()).getByRole('button', { name: 'No, it was not us' }))
    await userEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'No, it was not us' }))
    const now = await screen.findByRole('region', { name: 'Do this now' })
    expect(now).toHaveTextContent('Change the password of it-admin now.')
    expect(screen.getByText(/answered that it was not you/i)).toBeInTheDocument()
  })

  it('Not sure gives a text for the IT provider and leaves the question open', async () => {
    const user = userEvent.setup() // gives the page a clipboard
    await open('in-acc-admin')
    await user.click(within(card()).getByRole('button', { name: 'Not sure' }))
    const dialog = await screen.findByRole('dialog')
    const text = within(dialog).getByRole('textbox', { name: 'Text for your IT provider' })
    expect((text as HTMLTextAreaElement).value).toContain('it-admin signed in from 198.51.100.77 on FW-HQ')
    expect((text as HTMLTextAreaElement).value).toContain('/incidents/in-acc-admin')
    await user.click(within(dialog).getByRole('button', { name: 'Copy the text' }))
    expect(await navigator.clipboard.readText()).toContain('/incidents/in-acc-admin')
    await user.click(within(dialog).getByRole('button', { name: 'Close' }))
    await waitFor(() => expect(card()).toHaveTextContent('marked "Not sure"'))
    expect(within(card()).getByRole('button', { name: 'Yes, it was us' })).toBeEnabled()
  })

  it('an answer to an older state shows what is new and asks again', async () => {
    await open('in-acc-admin')
    await userEvent.click(within(card()).getByRole('button', { name: 'No, it was not us' }))
    const dialog = await screen.findByRole('dialog')
    seedAccessIncidents((l) => l.map((x) => (x.id === 'in-acc-admin'
      ? { ...x, rev: 9, steps: [...x.steps!, { ...x.steps![0]!, key: 'new-1', type: 'backup_deleted', level: 'critical', text: 'admin deleted the backups' }] }
      : x)))
    await userEvent.click(within(dialog).getByRole('button', { name: 'No, it was not us' }))
    await waitFor(() => expect(card()).toHaveTextContent('More happened since you opened this'))
    expect(card()).toHaveTextContent('admin deleted the backups')
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    expect(within(card()).getByRole('button', { name: 'No, it was not us' })).toBeEnabled()
  })

  it('a viewer reads the question and has no buttons', async () => {
    await open('in-acc-admin', 'viewer')
    expect(within(card()).getByRole('heading', { name: 'Was this you or your IT provider?' })).toBeInTheDocument()
    expect(within(card()).queryByRole('button')).not.toBeInTheDocument()
    expect(card()).toHaveTextContent('operator')
  })

  it('a scan and the list of known addresses ask their own questions', async () => {
    await open('in-acc-scan')
    expect(within(card()).getByRole('heading', { name: 'Is this computer meant to look at the others?' })).toBeInTheDocument()
  })

  it('the list of the first two weeks asks whether all are known, and each address can be pointed at', async () => {
    const reported: string[] = []
    server.use(http.post('*/api/v1/logs/activity/:id/not-us', ({ params }) => { reported.push(String(params.id)); return new HttpResponse(null, { status: 204 }) }))
    await open('in-acc-learned')
    expect(within(card()).getByRole('heading', { name: 'Do you know all of these?' })).toBeInTheDocument()
    // no "no" for the whole list: it would not say who
    expect(within(card()).getAllByRole('button').map((b) => b.textContent)).toEqual(['Yes, we know them all', 'Not sure'])
    await userEvent.click(screen.getByRole('button', { name: 'This was not us: marta signed in from 203.0.113.201 on FW-HQ (VPN)' }))
    await userEvent.click(within(await screen.findByRole('dialog', { name: 'Was this somebody else?' })).getByRole('button', { name: 'Yes, it was not us' }))
    await waitFor(() => expect(reported).toHaveLength(1))
    expect(reported[0]).toMatch(/^ev-/)
    await expectNoA11yViolations()
  })

  it('nobody but the list of a learned source has that button on its steps', async () => {
    await open('in-acc-admin')
    expect(screen.queryByRole('button', { name: /^This was not us/ })).not.toBeInTheDocument()
  })

  it('serious steps stand out with their level and the others do not', async () => {
    await open('in-acc-takeover')
    const list = screen.getByRole('list', { name: 'Steps' })
    const items = within(list).getAllByRole('listitem')
    expect(items).toHaveLength(8)
    expect(items[0]).not.toHaveTextContent(/Critical|High/)
    expect(items[3]).toHaveTextContent('Critical')
    expect(items[0]).toHaveTextContent('40 wrong passwords from 203.0.113.45 on FW-HQ for admin')
    // what exactly was done, in the device's words, stands under the sentence
    expect(within(items[6]!).getByText('Add firewall.vip rdp-in')).toBeInTheDocument()
    expect(screen.queryByRole('region', { name: 'Question for you' })).not.toBeInTheDocument()
  })

  it('a step opens its stored line, says when it is gone, and offers to try again after an error', async () => {
    let answer: 'line' | 'gone' | 'error' = 'error'
    server.use(http.get('*/api/v1/logs/lines', () => answer === 'error'
      ? HttpResponse.json({ error: { code: 'internal', message: 'The box could not read the line.' } }, { status: 500 })
      : HttpResponse.json({ items: answer === 'gone' ? [] : [{ id: '1', ts: new Date().toISOString(), source_id: 'ls-1', source_name: 'FW-HQ', line: 'type=event user="admin" action=login', host: null, app: null, message: 'x' }] })))
    await open('in-acc-takeover')
    const first = within(screen.getByRole('list', { name: 'Steps' })).getAllByRole('listitem')[0]!
    const toggle = within(first).getByRole('button', { name: /^Log line of / })
    await userEvent.click(toggle)
    expect(await within(first).findByRole('alert')).toHaveTextContent('could not read the line')
    answer = 'line'
    await userEvent.click(within(first).getByRole('button', { name: 'Try again' }))
    expect(await within(first).findByText('type=event user="admin" action=login')).toBeInTheDocument()
    expect(toggle).toHaveAttribute('aria-expanded', 'true')
    answer = 'gone'
    const second = within(screen.getByRole('list', { name: 'Steps' })).getAllByRole('listitem')[1]!
    await userEvent.click(within(second).getByRole('button', { name: /^Log line of / }))
    expect(await within(second).findByText('This line is no longer kept.')).toBeInTheDocument()
  })

  it.each([40, 200])('a story of %i steps shows the main ones and the rest on request', async (n) => {
    seedAccessIncidents((l) => l.map((x) => {
      if (x.id !== 'in-acc-takeover') return x
      const steps: IncidentStep[] = Array.from({ length: n }, (_, i) => ({ ...x.steps![0]!, key: `k${i}`, level: i % 10 === 0 ? 'high' : 'info', text: `step ${i}` }))
      return { ...x, steps }
    }))
    await open('in-acc-takeover')
    const list = screen.getByRole('list', { name: 'Steps' })
    const main = within(list).getAllByRole('listitem').length
    expect(main).toBeLessThanOrEqual(21)
    expect(within(list).getByText('step 0')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: `Show all ${n} steps` }))
    expect(within(list).getAllByRole('listitem')).toHaveLength(n)
  })

  it('an incident answered yes and one answered no say who answered', async () => {
    await open('in-acc-yes')
    expect(screen.getByText(/it@acme\.example answered that it was you/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Yes, it was us' })).not.toBeInTheDocument()
    expect(screen.queryByRole('region', { name: 'Do this' })).not.toBeInTheDocument()
  })

  it('the drawer of an access incident has the question and the steps', async () => {
    renderApp('/incidents?incident=in-acc-admin')
    const drawer = await screen.findByRole('dialog')
    expect(await within(drawer).findByRole('heading', { name: 'Was this you or your IT provider?' })).toBeInTheDocument()
    expect(within(drawer).getByRole('list', { name: 'Steps' })).toBeInTheDocument()
  })
})
