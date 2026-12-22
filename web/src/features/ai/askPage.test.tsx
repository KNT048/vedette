import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { toast } from 'sonner'
import { expectNoA11yViolations, renderApp } from '@/test/render'
import { server } from '@/test/server'
import type { AskAction, AskCommand, AskResult } from './types'

beforeEach(() => sessionStorage.clear())
afterEach(() => vi.restoreAllMocks())

const command: AskCommand = {
  title: 'Limit RDP on SRV-AD', where: 'PowerShell as administrator', code: 'Get-Rule\nSet-Rule -Remote <ADMIN_NETWORK>',
  placeholders: [{ name: '<ADMIN_NETWORK>', label: 'Admin network', example: '192.168.1.0/24' }],
  side_effect: 'Other addresses lose Remote Desktop.', undo: 'Set-Rule -Remote Any -Was <ADMIN_NETWORK>', verify: 'Connect from outside <ADMIN_NETWORK>: it fails.',
  basis: 'general', based_on: '', check: ['10.9.9.9', 'download.example.net'], undo_warnings: [{ line: 1, kind: 'broad_allow', text: 'opens it to any address' }], warnings: [{ line: 2, kind: 'lockout', text: 'can cut off your session' }], device: null,
}
const result = (over: Partial<AskResult> = {}): AskResult => ({
  id: 'ask-1', conversation_id: 'chat-1', question: 'limit rdp', asked_at: '2026-11-13T05:00:00.000Z', answer: ['Allow it from your admin network only.'],
  table: null, commands: [command], actions: [], tool_calls: [], citations: [{ title: 'Inventory' }], model: 'm', profile: 'p', tokens: { input: 1, output: 1 }, hooks: [], memories_suggested: 0, ...over,
})

async function send(question: string) {
  const box = await screen.findByRole('textbox', { name: 'Question' })
  await waitFor(() => expect(box).toBeEnabled())
  fireEvent.change(box, { target: { value: question } })
  await userEvent.click(screen.getByRole('button', { name: 'Ask' }))
}

async function commandBlock(r: AskResult = result()) {
  server.use(http.post('*/api/v1/ai/ask', () => HttpResponse.json(r)))
  renderApp('/assistant')
  await send('limit rdp')
  return screen.findByRole('region', { name: command.title })
}

describe('assistant: a command block (S-AI-5)', () => {
  it('shows where to run it, the side effect before the code, the addresses to check, the risky line and the basis', async () => {
    const block = await commandBlock()
    expect(within(block).getByText('PowerShell as administrator')).toBeInTheDocument()
    const effect = within(block).getByText('Other addresses lose Remote Desktop.', { exact: false })
    const code = within(block).getByLabelText(command.title, { selector: 'pre' })
    expect(effect.compareDocumentPosition(code) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    expect(within(block).getByText('download.example.net', { exact: false })).toHaveTextContent('Check these addresses and sites')
    expect(within(block).getByText('Undo', { selector: 'summary span' })).toHaveTextContent('has risky lines')
    const undo = within(block).getByLabelText(`Undo ${command.title}`, { selector: 'pre' })
    expect(undo.querySelector('[data-risky]')).toHaveTextContent('Risky: opens it to any address')
    const risky = code.querySelectorAll('[data-risky]')
    expect(risky).toHaveLength(1)
    expect(risky[0]).toHaveTextContent('Set-Rule')
    expect(risky[0]).toHaveTextContent('Risky: can cut off your session')
    expect(within(block).getByText("General knowledge: check it against the vendor's documentation")).toBeInTheDocument()
    // the welcome heading leaves with the first answer: the answer's own headings must stand without it
    await waitFor(() => expect(screen.queryByRole('heading', { name: 'What do you want to know?' })).not.toBeInTheDocument())
    expect(screen.getByRole('heading', { level: 2, name: /limit rdp/ })).toBeInTheDocument()
    await expectNoA11yViolations()
  })

  it('a value goes into the code, the undo and the check, and is never sent', async () => {
    const sent: string[] = []
    server.events.on('request:start', ({ request }) => { void request.clone().text().then((body) => sent.push(request.url + body)) })
    const block = await commandBlock()
    await userEvent.type(within(block).getByLabelText('Admin network'), '10.0.0.0/8, fd00::/8')
    expect(within(block).getByLabelText(command.title, { selector: 'pre' })).toHaveTextContent('-Remote 10.0.0.0/8, fd00::/8')
    expect(within(block).getByLabelText(`Undo ${command.title}`, { selector: 'pre' })).toHaveTextContent('-Was 10.0.0.0/8, fd00::/8')
    expect(within(block).getByText('Connect from outside 10.0.0.0/8, fd00::/8: it fails.')).toBeInTheDocument()
    expect(sent.join('\n')).not.toContain('fd00')
    server.events.removeAllListeners()
  })

  it.each(['1.1.1.1; reboot', 'a | b', '$(id)', '`id`', "' -x", 'a&b', '<b>', 'x > y'])('%s is refused and the placeholder stays', async (value) => {
    const block = await commandBlock()
    const input = within(block).getByLabelText('Admin network')
    fireEvent.change(input, { target: { value } })
    expect(input).toHaveAccessibleDescription('Use only letters, digits, spaces and . : / _ - ,')
    expect(input).toHaveAttribute('aria-invalid', 'true')
    expect(within(block).getByLabelText(command.title, { selector: 'pre' })).toHaveTextContent('-Remote <ADMIN_NETWORK>')
  })

  it('Copy takes the code as shown; with a placeholder left it copies and warns; Undo has its own Copy', async () => {
    const block = await commandBlock()
    const write = vi.fn().mockResolvedValue(undefined)
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: write } })
    const warning = vi.spyOn(toast, 'warning')
    fireEvent.click(within(block).getByRole('button', { name: `Copy: ${command.title}` }))
    await waitFor(() => expect(write).toHaveBeenLastCalledWith(command.code))
    await waitFor(() => expect(warning).toHaveBeenCalledWith('Copied with placeholders still to replace: <ADMIN_NETWORK>'))
    warning.mockClear()
    fireEvent.change(within(block).getByLabelText('Admin network'), { target: { value: '10.0.0.0/8' } })
    fireEvent.click(within(block).getByRole('button', { name: `Copy: Undo ${command.title}` }))
    await waitFor(() => expect(write).toHaveBeenLastCalledWith('Set-Rule -Remote Any -Was 10.0.0.0/8'))
    expect(warning).not.toHaveBeenCalled()
  })

  it('list lines of an answer are one list and words in backticks are code, all as text', async () => {
    server.use(http.post('*/api/v1/ai/ask', () => HttpResponse.json(result({ commands: [], answer: ['Run `winver` first.', '• one <b>', '• two `x`', 'Then stop.'] }))))
    renderApp('/assistant')
    await send('what now')
    const answer = await screen.findByRole('region', { name: /^Answer to/ })
    expect(within(answer).getByText('winver').tagName).toBe('CODE')
    const list = within(answer.querySelector<HTMLElement>('[data-ai]')!).getByRole('list')
    expect(within(list).getAllByRole('listitem').map((li) => li.textContent)).toEqual(['one <b>', 'two x'])
    expect(answer.querySelector('b')).toBeNull()
  })

  it('markup in a command is shown as text', async () => {
    const block = await commandBlock(result({ commands: [{ ...command, code: '<img src=x onerror=alert(1)>', warnings: [] }] }))
    expect(within(block).getByText('<img src=x onerror=alert(1)>')).toBeInTheDocument()
    expect(block.querySelector('img')).toBeNull()
  })

  it('the sample data answers how to limit RDP on a device with a block', async () => {
    renderApp('/assistant')
    await send('How do I limit RDP on SRV-AD to my admin network?')
    const block = await screen.findByRole('region', { name: 'Limit RDP on SRV-AD to the admin network' })
    expect(within(block).getByLabelText('Admin network')).toBeInTheDocument()
  })
})

describe('assistant: while a question runs, suggestions, history, about (S-AI-5)', () => {
  const held = () => {
    let answer = () => {}
    const wait = new Promise<void>((r) => { answer = r })
    const bodies: Record<string, unknown>[] = []
    server.use(http.post('*/api/v1/ai/ask', async ({ request }) => { bodies.push(await request.json() as Record<string, unknown>); await wait; return HttpResponse.json(result()) }))
    return { bodies, answer: () => answer() }
  }

  it('lists the steps in plain words as the box reports them', async () => {
    const { bodies, answer } = held()
    const asked: string[] = []
    server.use(http.get('*/api/v1/ai/ask/progress/:id', ({ params }) => {
      asked.push(String(params.id))
      return HttpResponse.json({ writing: false, steps: [{ tool: 'search_assets', area: '', result: '13 devices' }, { tool: 'vendor_advisories__get', area: '', result: '' }, { tool: 'read_box', area: 'incidents', result: '' }, { tool: 'read_box', area: 'something', result: '' }] })
    }))
    renderApp('/assistant')
    await send('what is here')
    const steps = await screen.findByRole('list', { name: 'Steps so far' })
    expect(steps).toHaveTextContent('Searching devices13 devices')
    expect(steps).toHaveTextContent('Looking something up')
    expect(steps).toHaveTextContent('Reading incidents')
    expect(steps).toHaveTextContent('Reading data of this box')
    expect(asked[0]).toBe(bodies[0]!.progress_id)
    answer()
    await waitFor(() => expect(screen.queryByRole('list', { name: 'Steps so far' })).toBeNull())
  })

  it('a progress read that finds nothing says nothing', async () => {
    const { answer } = held()
    let reads = 0
    server.use(http.get('*/api/v1/ai/ask/progress/:id', () => { reads++; return HttpResponse.json({ error: { code: 'not_found', message: 'No question is running under this id.' } }, { status: 404 }) }))
    renderApp('/assistant')
    await send('what is here')
    await waitFor(() => expect(reads).toBeGreaterThan(0))
    expect(screen.queryByText('No question is running under this id.')).toBeNull()
    expect(screen.queryByRole('alert')).toBeNull()
    answer()
  })

  it('Stop gives up on the question and puts it back in the box; a late answer is not shown', async () => {
    const { answer } = held()
    renderApp('/assistant')
    await send('what is here')
    const box = screen.getByRole('textbox', { name: 'Question' })
    expect(box).toHaveValue('')
    await userEvent.click(await screen.findByRole('button', { name: 'Stop' }))
    await waitFor(() => expect(box).toHaveValue('what is here'))
    expect(screen.queryByRole('button', { name: 'Stop' })).toBeNull()
    answer()
    expect(screen.queryByRole('region', { name: /^Answer to/ })).toBeNull()
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('an answer that comes while another conversation is open moves nobody: it is told, with a way there', async () => {
    const said = vi.spyOn(toast, 'success')
    server.use(http.get('*/api/v1/ai/conversations/:id', ({ params }) => HttpResponse.json({ id: params.id, title: 'Other', turns: [result({ id: 'ask-0', conversation_id: String(params.id), question: 'older question', commands: [] })] })),
      http.get('*/api/v1/ai/conversations', () => HttpResponse.json({ items: [{ id: 'chat-b', title: 'Other talk', questions: 1, updated_at: '2026-11-13T05:00:00.000Z' }] })))
    const { answer } = held()
    renderApp('/assistant')
    await send('what is here')
    await userEvent.click(screen.getByRole('button', { name: 'History' }))
    await userEvent.click(await screen.findByRole('button', { name: /^Other talk/ }))
    expect(await screen.findByText('Still answering in another conversation: what is here')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Stop' })).toBeInTheDocument()
    answer()
    await waitFor(() => expect(said).toHaveBeenCalledWith('Your question is answered', expect.objectContaining({ description: 'what is here' })))
    expect(screen.getByRole('region', { name: 'Answer to: older question' })).toBeInTheDocument()
    expect(screen.getByRole('textbox', { name: 'Follow-up question' })).toHaveValue('')
  })

  it('a question answered while the person was on another page is no draft when they return', async () => {
    const said = vi.spyOn(toast, 'success')
    const { answer } = held()
    renderApp('/assistant')
    await send('what is here')
    await userEvent.click(screen.getByRole('link', { name: 'Usage' }))
    await waitFor(() => expect(screen.queryByRole('textbox', { name: 'Question' })).toBeNull())
    expect(sessionStorage.getItem('vedette.ask.draft')).toBe('what is here')
    answer()
    await waitFor(() => expect(said).toHaveBeenCalled())
    expect(sessionStorage.getItem('vedette.ask.draft')).toBeNull()
  })

  it('suggestions are worded here, three at most, and one sends the question as shown', async () => {
    const { bodies } = held()
    server.use(http.get('*/api/v1/ai/ask/suggestions', () => HttpResponse.json({ items: [{ key: 'fix_first', device: '' }, { key: 'limit_rdp', device: 'PC <1> & 2' }, { key: 'incidents', device: '' }, { key: 'review_devices', device: '' }] })))
    renderApp('/assistant')
    const group = await screen.findByRole('group', { name: 'Suggested questions' })
    expect(within(group).getAllByRole('button')).toHaveLength(3)
    await userEvent.click(within(group).getByRole('button', { name: 'How do I limit RDP on PC <1> & 2 to my admin network?' }))
    await waitFor(() => expect(bodies[0]?.question).toBe('How do I limit RDP on PC <1> & 2 to my admin network?'))
  })

  it('suggestions that cannot be read show none', async () => {
    let reads = 0
    server.use(http.get('*/api/v1/ai/ask/suggestions', () => { reads++; return HttpResponse.json({ error: { code: 'x', message: 'no' } }, { status: 500 }) }))
    renderApp('/assistant')
    await waitFor(() => expect(reads).toBe(1))
    expect(screen.queryByRole('group', { name: 'Suggested questions' })).toBeNull()
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('History opens the conversations in a sheet and closes again', async () => {
    renderApp('/assistant')
    await userEvent.click(await screen.findByRole('button', { name: 'History' }))
    const sheet = await screen.findByRole('dialog', { name: 'Your conversations' })
    expect(within(sheet).getByText('Only you see your conversations. The box keeps your last 50.')).toBeInTheDocument()
    await userEvent.keyboard('{Escape}')
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
  })

  it('a link from a device fills the box and sends what it is about with the first question only', async () => {
    const bodies: Record<string, unknown>[] = []
    server.use(http.post('*/api/v1/ai/ask', async ({ request }) => { bodies.push(await request.json() as Record<string, unknown>); return HttpResponse.json(result({ commands: [] })) }))
    renderApp('/assistant?about=device:a-srvad&q=How%20do%20I%20harden%20it%3F')
    const box = await screen.findByRole('textbox', { name: 'Question' })
    await waitFor(() => expect(box).toHaveValue('How do I harden it?'))
    expect(screen.getByText('About this device')).toBeInTheDocument()
    await waitFor(() => expect(box).toBeEnabled())
    await userEvent.click(screen.getByRole('button', { name: 'Ask' }))
    const follow = await screen.findByRole('textbox', { name: 'Follow-up question' })
    expect(screen.queryByText('About this device')).toBeNull()
    fireEvent.change(follow, { target: { value: 'and then?' } })
    await userEvent.click(screen.getByRole('button', { name: 'Ask' }))
    await waitFor(() => expect(bodies).toHaveLength(2))
    expect(bodies[0]!.about).toEqual({ kind: 'device', id: 'a-srvad' })
    expect(bodies[1]).not.toHaveProperty('about')
  })

  it('what the question is about can be removed; an unknown kind is ignored', async () => {
    const { bodies } = held()
    renderApp('/assistant?about=finding:f-1')
    await userEvent.click(await screen.findByRole('button', { name: 'Remove what the question is about' }))
    expect(screen.queryByText('About this finding')).toBeNull()
    await send('what is here')
    await waitFor(() => expect(bodies).toHaveLength(1))
    expect(bodies[0]).not.toHaveProperty('about')
  })
})

describe('assistant: what a person may do next (S-AI-5)', () => {
  const ran: { url: string; body: string }[] = []
  beforeEach(() => {
    ran.length = 0
    server.events.on('request:start', ({ request }) => {
      if (request.method !== 'GET' && !request.url.endsWith('/ai/ask')) void request.clone().text().then((body) => ran.push({ url: `${request.method} ${new URL(request.url).pathname}`, body }))
    })
  })
  afterEach(() => server.events.removeAllListeners())

  const action = (kind: AskAction['kind'], id: string, name: string, href: string): AskAction => ({ kind, id, name, href })
  const srv = action('check_device', 'a-srvad', 'SRV-AD', '/devices/a-srvad')
  async function answered(over: Partial<AskResult>, role: 'admin' | 'operator' | 'viewer' = 'admin') {
    server.use(http.post('*/api/v1/ai/ask', () => HttpResponse.json(result({ commands: [], ...over }))))
    renderApp('/assistant', { role })
    if (role === 'viewer') return
    await send('what now')
    return screen.findByRole('region', { name: /^Answer to/ })
  }

  it('a block for a device offers its check once, and says the check runs', async () => {
    const said = vi.spyOn(toast, 'success')
    server.use(http.post('*/api/v1/scanning/engines/nmap-discovery/run', () => HttpResponse.json({ engine: 'nmap-discovery', id: 'r1', label: 'Check', target_id: 'a-srvad', started_at: '2026-11-13T05:00:00.000Z', progress: null, queued: false }, { status: 202 })))
    const answer = (await answered({ commands: [{ ...command, device: { id: 'a-srvad', name: 'SRV-AD' } }], actions: [srv] }))!
    expect(await within(answer).findByText('Applied it on SRV-AD?')).toBeInTheDocument()
    const buttons = within(answer).getAllByRole('button', { name: 'Check now' })
    expect(buttons).toHaveLength(1)
    await userEvent.click(buttons[0]!)
    await waitFor(() => expect(said).toHaveBeenCalledWith('Scan started'))
    expect(JSON.parse(ran.find((r) => r.url.endsWith('/nmap-discovery/run'))!.body)).toEqual({ targets: ['a-srvad'] })
  })

  it("a refused check says the box's reason", async () => {
    server.use(http.post('*/api/v1/scanning/engines/nmap-discovery/run', () => HttpResponse.json({ error: { code: 'excluded', message: 'This device is excluded from scans.' } }, { status: 409 })))
    const said = vi.spyOn(toast, 'error')
    const answer = (await answered({ actions: [srv] }))!
    await userEvent.click(await within(answer).findByRole('button', { name: 'Check now' }))
    await waitFor(() => expect(said).toHaveBeenCalledWith('This device is excluded from scans.'))
  })

  it('a device outside the automatic scans asks for consent, and the check goes with it', async () => {
    server.use(http.post('*/api/v1/scanning/engines/nmap-discovery/run', () => HttpResponse.json({ error: { code: 'needs_consent', message: 'Confirm it.', details: { target: 'a-srvad', reason: 'outside_networks' } } }, { status: 400 })))
    const answer = (await answered({ actions: [srv] }))!
    await userEvent.click(await within(answer).findByRole('button', { name: 'Check now' }))
    expect(await screen.findByRole('dialog')).toBeInTheDocument()
  })

  it('an old card changes nothing that was done since: a resolved incident and an added device say so', async () => {
    server.use(http.get('*/api/v1/notify/incidents/:id', () => HttpResponse.json({ incident: { status: 'resolved' }, previews: [] })), http.get('*/api/v1/inventory/devices/:id', () => HttpResponse.json({ asset: { approved: true }, suspicious: true })))
    const answer = (await answered({ actions: [action('resolve_incident', 'inc-1', 'Scan', '/incidents/inc-1'), action('approve_device', 'a-new', 'New phone', '/devices/a-new')] }))!
    await userEvent.click(await within(answer).findByRole('button', { name: 'Resolve' }))
    expect(await within(answer).findByText('The incident is resolved.')).toBeInTheDocument()
    await userEvent.click(within(answer).getByRole('button', { name: 'Add device' }))
    expect(await within(answer).findByText('The device is added.')).toBeInTheDocument()
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(ran).toEqual([])
  })

  it('an operator gets no check, and can add a device; after it the card has no button', async () => {
    server.use(http.post('*/api/v1/inventory/devices/:id/approve', () => HttpResponse.json({ ok: true })), http.get('*/api/v1/inventory/devices/:id', () => HttpResponse.json({ asset: { approved: false }, suspicious: false })))
    const answer = (await answered({ commands: [{ ...command, device: { id: 'a-srvad', name: 'SRV-AD' } }], actions: [action('approve_device', 'a-new', 'New phone', '/devices/a-new')] }, 'operator'))!
    expect(await within(answer).findByRole('link', { name: 'New phone' })).toHaveAttribute('href', '/devices/a-new')
    expect(within(answer).queryByRole('button', { name: 'Check now' })).toBeNull()
    expect(within(answer).queryByText(/Applied it/)).toBeNull()
    await userEvent.click(within(answer).getByRole('button', { name: 'Add device' }))
    expect(await within(answer).findByText('The device is added.')).toBeInTheDocument()
    expect(within(answer).queryByRole('button', { name: 'Add device' })).toBeNull()
    expect(ran.map((r) => r.url)).toContain('POST /api/v1/inventory/devices/a-new/approve')
  })

  it('nothing runs before the press, and resolving an incident asks first, with a note', async () => {
    server.use(http.patch('*/api/v1/notify/incidents/:id', () => HttpResponse.json({})), http.get('*/api/v1/notify/incidents/:id', () => HttpResponse.json({ incident: { status: 'new' }, previews: [] })))
    const answer = (await answered({ actions: [action('resolve_incident', 'inc-1', 'Scan from a guest device', '/incidents/inc-1')] }))!
    const open = await within(answer).findByRole('button', { name: 'Resolve' })
    expect(ran).toEqual([])
    await userEvent.click(open)
    const dialog = await screen.findByRole('dialog', { name: 'Resolve this incident?' })
    await userEvent.type(within(dialog).getByLabelText('Note (optional)'), 'blocked')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Resolve' }))
    expect(await within(answer).findByText('The incident is resolved.')).toBeInTheDocument()
    expect(JSON.parse(ran.find((r) => r.url === 'PATCH /api/v1/notify/incidents/inc-1')!.body)).toEqual({ status: 'resolved', note: 'blocked' })
  })

  it('a finding opens the close dialog; one that is gone says so in words', async () => {
    renderApp('/assistant')
    await send('Which findings are confirmed?')
    const answer = await screen.findByRole('region', { name: /^Answer to/ })
    await userEvent.click(await within(answer).findByRole('button', { name: 'Close…' }))
    expect(await screen.findByRole('dialog', { name: /CVE-/ })).toBeInTheDocument()
  })

  it('an old card for a finding that no longer exists shows the refusal', async () => {
    server.use(http.get('*/api/v1/findings/:id', () => HttpResponse.json({ error: { code: 'not_found', message: 'No such finding.' } }, { status: 404 })))
    const answer = (await answered({ actions: [action('handle_finding', 'f-gone', 'CVE-2022-27593 on NAS', '/findings/f-gone')] }))!
    await userEvent.click(await within(answer).findByRole('button', { name: 'Close…' }))
    expect(await within(answer).findByRole('alert')).toHaveTextContent('No such finding.')
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  it('a viewer asks nothing, so a reopened card has no button', async () => {
    server.use(
      http.get('*/api/v1/ai/conversations/:id', () => HttpResponse.json({ id: 'chat-1', title: 'x', turns: [result({ commands: [], actions: [srv, action('handle_finding', 'f-1', 'CVE on NAS', '/findings/f-1')] })] })),
    )
    renderApp('/assistant?c=chat-1', { role: 'viewer' })
    const answer = await screen.findByRole('region', { name: /^Answer to/ })
    expect(await within(answer).findByRole('link', { name: 'SRV-AD' })).toBeInTheDocument()
    expect(within(answer).queryByRole('button', { name: /Check now|Close|Resolve|Add device/ })).toBeNull()
  })
})

describe('Ask AI from the page of a thing (S-AI-5)', () => {
  it('the device page links to a question about that device', async () => {
    renderApp('/devices/a-srvad')
    await waitFor(() => expect(screen.getAllByRole('link', { name: 'Ask AI' }).map((l) => l.getAttribute('href'))).toContain('/assistant?about=device:a-srvad'), { timeout: 10_000 })
  })
})
