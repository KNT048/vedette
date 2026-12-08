// AI harness (S-AI-7): the hook engine, "Ask your data" applying hooks, and a few actions in the UI.
import { describe, expect, it } from 'vitest'
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router'
import { Toaster } from 'sonner'
import { makeQueryClient } from '@/app/App'
import { server } from '@/test/server'
import { eachOption } from '@/test/formMatrix'
import { sessionStore } from '@/mocks/stores'
import AiSettings from './AiSettings'
import { activeDefs, builtinHookState, customHooksStore, knowledgeSettings, knowledgeStore, runHooks } from './harness'
import type { AskResult } from './types'

void server
const api = (path: string, init?: RequestInit) => fetch(`${location.origin}/api/v1${path}`, { headers: { 'Content-Type': 'application/json' }, ...init })
const post = (path: string, b: unknown) => api(path, { method: 'POST', body: JSON.stringify(b) })
const ask = async (question: string) => (await (await post('/ai/ask', { question })).json()) as AskResult
const asAdmin = () => sessionStore.set({ userId: 'u-admin' })

describe('hook engine', () => {
  it('masks email and phone, refuses ID numbers, masks a name next to an account', () => {
    const d = activeDefs()
    const m = runHooks('Mail an.nguyen@example.com or call 0912 345 678 about account Nguyen Van An', 'before_ai', d)
    expect(m.outcome).toBe('masked')
    expect(m.text).not.toMatch(/example\.com|0912|Nguyen/)
    expect(m.hits.map((h) => h.action)).toEqual(['mask', 'mask', 'mask'])
    expect(runHooks('CCCD 079123456789 owns this laptop', 'before_ai', d).outcome).toBe('blocked')
    expect(runHooks('Which machines still expose RDP on 192.168.10.5?', 'before_ai', d).outcome).toBe('pass')
  })

  it('security-only refuses off-topic work; turning it off lets it through', () => {
    expect(runHooks('Write a poem about my firewall', 'before_ai', activeDefs()).outcome).toBe('blocked')
    builtinHookState.set({ 'security-only': false })
    expect(runHooks('Write a poem about my firewall', 'before_ai', activeDefs()).outcome).toBe('pass')
  })

  it('custom hooks run at their own stage; a disabled hook does nothing', () => {
    customHooksStore.set([{ id: 'h', name: 'Falcon', when: 'after_ai', match: { type: 'keywords', pattern: 'project falcon' }, action: 'block', message: 'No code names.', enabled: true }])
    expect(runHooks('about Project Falcon', 'before_ai', activeDefs()).outcome).toBe('pass')
    expect(runHooks('about Project Falcon', 'after_ai', activeDefs()).outcome).toBe('blocked')
    customHooksStore.update((l) => l.map((x) => ({ ...x, enabled: false })))
    expect(runHooks('about Project Falcon', 'after_ai', activeDefs()).outcome).toBe('pass')
  })
})

describe('ask your data applies hooks', () => {
  it('masks an email or phone before the AI sees it and names the hook', async () => {
    asAdmin()
    const r = await ask('Which machines still expose RDP? Reply to an.nguyen@example.com')
    expect(r.question).not.toContain('example.com')
    expect(r.hooks.some((h) => h.id === 'block-pii' && h.action === 'mask')).toBe(true)
    expect(r.model).not.toBe('')
  })
  it('blocks an ID number: no AI call, no tokens, a clear message', async () => {
    asAdmin()
    const r = await ask('Whose laptop is this? ID 079123456789')
    expect(r.tokens).toEqual({ input: 0, output: 0 })
    expect(r.answer[0]).toMatch(/ID number/)
    expect(r.question).not.toContain('079123456789')
    expect(r.hooks[0]).toMatchObject({ id: 'block-pii', action: 'block' })
  })
  it('refuses an off-topic request only while "Security work only" is on', async () => {
    asAdmin()
    const r = await ask('write a poem')
    expect(r.hooks[0]).toMatchObject({ id: 'security-only', action: 'block' })
    expect(r.answer[0]).toMatch(/only helps with the security/)
    await api('/ai/hooks/builtin/security-only', { method: 'PUT', body: JSON.stringify({ enabled: false }) })
    expect((await ask('write a poem')).hooks).toEqual([])
  })
  it('the locked hook cannot be turned off', async () => {
    asAdmin()
    const res = await api('/ai/hooks/builtin/write-approval', { method: 'PUT', body: JSON.stringify({ enabled: false }) })
    expect(res.status).toBe(400)
  })
  it('rejects a broken regex', async () => {
    asAdmin()
    const bad = await post('/ai/hooks', { name: 'x', when: 'before_ai', match: { type: 'regex', pattern: '(' }, action: 'block', message: 'No.', enabled: true })
    expect(bad.status).toBe(400)
  })
})

describe('Settings, AI tabs', () => {
  function renderAt(url: string) {
    asAdmin()
    const qc = makeQueryClient()
    return render(<QueryClientProvider client={qc}><MemoryRouter initialEntries={[url]}><AiSettings /></MemoryRouter><Toaster /></QueryClientProvider>)
  }
  it('an old ?tab=rules opens Advanced; built-in rules are read-only, one click away, beside a custom rule', async () => {
    renderAt('/settings/ai?tab=rules')
    await userEvent.click(await screen.findByRole('button', { name: /^\d+ built-in rules$/ }, { timeout: 5000 }))
    expect(await screen.findByText("Only help with the security of this company's network.")).toBeInTheDocument()
    expect(screen.getByRole('tab', { name: 'Advanced' })).toHaveAttribute('aria-selected', 'true') // Rules is a group of Advanced now
    expect(await screen.findByText(/Name every device by its hostname/)).toBeInTheDocument()
  })
  it('a refused delete says why inside its dialog, which stays open; reopened, the old error is gone', async () => {
    server.use(http.delete('*/api/v1/ai/rules/:id', () => HttpResponse.json({ error: { code: 'busy', message: 'The rules are being saved by another person.' } }, { status: 409 })))
    const user = userEvent.setup()
    renderAt('/settings/ai?tab=rules')
    const del = await screen.findByRole('button', { name: /^Delete Name every device by its hostname/ })
    await user.click(del)
    let dlg = await screen.findByRole('dialog', { name: 'Delete this rule?' })
    await user.click(within(dlg).getByRole('button', { name: 'Delete' }))
    expect(await within(dlg).findByRole('alert')).toHaveTextContent('The rules are being saved by another person.')
    expect(screen.getByRole('dialog', { name: 'Delete this rule?' })).toBe(dlg)
    await user.click(within(dlg).getByRole('button', { name: 'Cancel' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    await user.click(del)
    dlg = await screen.findByRole('dialog', { name: 'Delete this rule?' })
    expect(within(dlg).queryByRole('alert')).toBeNull()
  })
  it('the Connections tab only points to Settings → Connections', async () => {
    renderAt('/settings/ai?tab=connections')
    const link = await screen.findByRole('link', { name: 'Settings → Connections' })
    expect(link).toHaveAttribute('href', '/settings/connections')
    expect(screen.queryByRole('button', { name: 'Add connection' })).toBeNull()
  })
  it('hooks tab: built-in "Write tools need approval" is locked on; a sample with an email is masked', async () => {
    renderAt('/settings/ai?tab=hooks')
    const locked = await screen.findByRole('switch', { name: 'Hook enabled: Write tools need approval' })
    expect(locked).toBeDisabled()
    expect(locked).toBeChecked()
    await userEvent.click(screen.getByRole('button', { name: 'Try the hooks' }))
    await userEvent.type(screen.getByLabelText('Sample text'), 'mail me at an@example.com')
    await userEvent.click(screen.getByRole('button', { name: 'Test' }))
    expect(await screen.findByText('Masked')).toBeInTheDocument()
    await waitFor(() => expect(screen.getByText(/mail me at \[masked\]/)).toBeInTheDocument())
  })
  it('knowledge tab says that building the index sends nothing to the cloud profile that is chosen', async () => {
    renderAt('/settings/ai?tab=knowledge')
    const sel = await screen.findByLabelText('AI model for the index')
    await userEvent.selectOptions(sel, 'p-haiku')
    expect(await screen.findByText(/Building the index sends nothing to api\.anthropic\.com/)).toBeInTheDocument()
  })
  it('knowledge tab: a PDF is picked and uploaded; another type is refused on the page (S-AI-7, INV-10)', async () => {
    renderAt('/settings/ai?tab=knowledge')
    await userEvent.selectOptions(await screen.findByLabelText('AI model for the index'), 'p-haiku')
    await waitFor(() => expect(screen.getByRole('button', { name: 'Upload document' })).toBeEnabled())
    const input = screen.getByTestId('kb-file')
    await userEvent.upload(input, new File(['%PDF-1.4\n%fake but named right\n'], 'runbook.pdf', { type: 'application/pdf' }), { applyAccept: false })
    await waitFor(() => expect(knowledgeStore.get().some((d) => d.name === 'runbook.pdf')).toBe(true))
    expect(screen.queryByText(/cannot be added/)).toBeNull()
    await userEvent.upload(input, new File(['x'], 'photo.png', { type: 'image/png' }), { applyAccept: false })
    expect(await screen.findByText(/photo\.png cannot be added/)).toBeInTheDocument()
  })
  it('knowledge tab: the index error goes once a profile is saved; a fake PDF is named in a sentence; "1 chunk"', async () => {
    knowledgeSettings.set({ index_profile: null })
    knowledgeStore.update((l) => [{ id: 'kd-small', name: 'vlan-notes.md', size: 900, jobs: ['ask-my-data'], uploaded_at: new Date(Date.now() - 86_400_000).toISOString() }, ...l])
    renderAt('/settings/ai?tab=knowledge')
    expect(await screen.findByText(/1 KB · 1 chunk ·/)).toBeInTheDocument()
    const input = screen.getByTestId('kb-file')
    await userEvent.upload(input, new File(['%PDF-1.4\n'], 'runbook.pdf', { type: 'application/pdf' }), { applyAccept: false })
    expect(await screen.findByText('Choose an AI profile for the index before adding documents.')).toBeInTheDocument()
    await userEvent.selectOptions(screen.getByLabelText('AI model for the index'), 'p-haiku')
    await waitFor(() => expect(screen.queryByText('Choose an AI profile for the index before adding documents.')).toBeNull())
    await userEvent.upload(input, new File([new Uint8Array([0x13, 0x99, 0x00, 0xfe, 0x42])], 'broken.pdf', { type: 'application/pdf' }), { applyAccept: false })
    expect(await screen.findByText('broken.pdf is not a PDF file. Only PDF, MD, TXT and DOCX files can be added.')).toBeInTheDocument()
    // a text file the box would refuse is refused by the mock in the same words (decodeText): Latin-1 bytes, and a NUL
    await userEvent.upload(input, new File([new Uint8Array([0x63, 0x61, 0x66, 0xe9])], 'menu.txt', { type: 'text/plain' }), { applyAccept: false })
    expect(await screen.findByText('menu.txt is not UTF-8 text. Save it as UTF-8 and add it again. Only PDF, MD, TXT and DOCX files can be added.')).toBeInTheDocument()
    await userEvent.upload(input, new File([new Uint8Array([0x61, 0x00, 0x62])], 'nul.md', { type: 'text/markdown' }), { applyAccept: false })
    expect(await screen.findByText('nul.md is not a text file. Only PDF, MD, TXT and DOCX files can be added.')).toBeInTheDocument()
  })
})

describe('Hooks form: form matrix', () => {
  function renderTab(tab: string) {
    asAdmin()
    return render(<QueryClientProvider client={makeQueryClient()}><MemoryRouter initialEntries={[`/settings/ai?tab=${tab}`]}><AiSettings /></MemoryRouter><Toaster /></QueryClientProvider>)
  }
  it('a hook: keywords and regex have their own hint and an empty pattern; the pattern does not carry over; each action explains itself', async () => {
    renderTab('hooks')
    await userEvent.click((await screen.findAllByRole('button', { name: 'Add hook' }))[0]!)
    const dlg = await screen.findByRole('dialog', { name: 'Add hook' })
    const type = within(dlg).getByLabelText('Match by')
    await userEvent.type(within(dlg).getByLabelText('Keywords'), 'project falcon, salary')
    await eachOption([
      { option: 'Regex', shown: ['Regular expression', /For example: password/], hidden: [/Separate words with commas/] },
      { option: 'Keywords', shown: ['Keywords', /Separate words with commas/], hidden: ['Regular expression'] },
    ], async (o) => { await userEvent.selectOptions(type, within(type).getByRole('option', { name: o })) }, dlg)
    expect(within(dlg).getByLabelText('Keywords')).toHaveValue('')
    expect(within(dlg).queryByLabelText('Regular expression')).toBeNull()
    const action = within(dlg).getByLabelText('What it does')
    for (const [o, hint] of [['Block', /not sent or the answer/], ['Mask', /replaced with \[masked\]/], ['Require approval', /waits until a person approves/]] as const) {
      await userEvent.selectOptions(action, within(action).getByRole('option', { name: o }))
      expect(within(dlg).getByText(hint)).toBeInTheDocument()
    }
    // the server refuses a regex that does not compile, and keywords that are only separators
    expect((await post('/ai/hooks', { name: 'x', when: 'before_ai', match: { type: 'keywords', pattern: ' , ' }, action: 'block', message: 'No.', enabled: true })).status).toBe(400)
  })

  it('a test result holds for the hook it ran on: changing the action or the words hides it', async () => {
    renderTab('hooks')
    await userEvent.click((await screen.findAllByRole('button', { name: 'Add hook' }))[0]!)
    const dlg = await screen.findByRole('dialog', { name: 'Add hook' })
    fireEvent.change(within(dlg).getByLabelText('Keywords'), { target: { value: 'falcon' } })
    fireEvent.change(within(dlg).getByLabelText('Sample text'), { target: { value: 'status of project falcon' } })
    const action = within(dlg).getByLabelText('What it does')
    await eachOption([
      { option: 'Mask', hidden: ['Blocked'] },
      { option: 'other words', hidden: ['Blocked'] },
    ], async (o) => {
      await userEvent.selectOptions(action, 'Block')
      fireEvent.change(within(dlg).getByLabelText('Keywords'), { target: { value: 'falcon' } })
      await userEvent.click(within(dlg).getByRole('button', { name: 'Test' }))
      await within(dlg).findByText('Blocked')
      if (o === 'Mask') await userEvent.selectOptions(action, 'Mask')
      else fireEvent.change(within(dlg).getByLabelText('Keywords'), { target: { value: 'nothing-matches' } })
    }, dlg)
  })
})
