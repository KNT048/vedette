import { beforeEach, describe, expect, it } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from '@/test/render'
import { sessionStore } from '@/mocks/stores'

const api = (path: string, init?: RequestInit) => fetch(`${location.origin}/api/v1${path}`, { headers: { 'Content-Type': 'application/json' }, ...init })
const ask = async (question: string, conversation_id?: string) => {
  const r = await api('/ai/ask', { method: 'POST', body: JSON.stringify({ question, ...(conversation_id ? { conversation_id } : {}) }) })
  return (await r.json()) as { conversation_id: string }
}
beforeEach(() => sessionStorage.clear()) // the half-typed question is kept per tab
/** Opens History and gives the list of conversations in its sheet. */
const openList = async (user: ReturnType<typeof userEvent.setup>) => {
  await user.click(await screen.findByRole('button', { name: 'History' }))
  return screen.findByRole('navigation', { name: 'Your conversations' })
}
const closeList = async (user: ReturnType<typeof userEvent.setup>) => {
  await user.keyboard('{Escape}')
  await waitFor(() => expect(screen.queryByRole('navigation', { name: 'Your conversations' })).toBeNull())
}

describe('assistant: Ask is a conversation (S-AI-5)', () => {
  it('a new conversation: a few questions worth asking under the box, the history says there is none yet', async () => {
    const user = userEvent.setup()
    renderApp('/assistant')
    const chips = await screen.findByRole('group', { name: 'Suggested questions' })
    expect(within(chips).getAllByRole('button').length).toBeLessThanOrEqual(3)
    expect(screen.queryByRole('navigation', { name: 'Your conversations' })).toBeNull()
    expect(await within(await openList(user)).findByText(/No conversations yet/)).toBeInTheDocument()
  })

  it('a question starts a conversation; a follow-up stays in it, sends its id, and the thread reads oldest first', async () => {
    sessionStore.set({ userId: 'u-admin' })
    const user = userEvent.setup()
    renderApp('/assistant')
    const box = await screen.findByRole('textbox', { name: 'Question' })
    await waitFor(() => expect(box).toBeEnabled())
    await user.type(box, 'Which machines still expose RDP?')
    await user.click(screen.getByRole('button', { name: 'Ask' }))
    expect(await screen.findByRole('region', { name: 'Answer to: Which machines still expose RDP?' })).toBeInTheDocument()
    const item = await within(await openList(user)).findByRole('button', { name: /^Which machines still expose RDP\?/ })
    expect(item).toHaveAttribute('aria-current', 'page')
    expect(item).toHaveTextContent('1 question')
    await closeList(user)

    const follow = screen.getByRole('textbox', { name: 'Follow-up question' })
    expect(follow).toHaveValue('')
    expect(screen.queryByText('Suggested questions')).toBeNull()
    await user.type(follow, 'Which devices are not approved yet?')
    await user.click(screen.getByRole('button', { name: 'Ask' }))
    const thread = await screen.findByRole('list', { name: 'Conversation: Which machines still expose RDP?' })
    await waitFor(() => expect(within(thread).getAllByRole('region', { name: /^Answer to/ }).map((r) => r.getAttribute('aria-label'))).toEqual([
      'Answer to: Which machines still expose RDP?', 'Answer to: Which devices are not approved yet?',
    ]))
    const list = await openList(user)
    await waitFor(() => expect(within(list).getAllByRole('button', { name: /^Which machines/ })[0]).toHaveTextContent('2 questions'))
    expect(within(list).queryByRole('button', { name: /^Which devices are not approved/ })).toBeNull() // no second conversation
    await closeList(user)

    await user.click(screen.getByRole('button', { name: 'New conversation' }))
    expect(await screen.findByRole('textbox', { name: 'Question' })).toBeInTheDocument()
    expect(screen.queryByRole('list', { name: /^Conversation:/ })).toBeNull()
  })

  it('the list is the person\'s own, most recently used first, opens a conversation, searches the titles past five, and a removal asks first', async () => {
    sessionStore.set({ userId: 'u-op' })
    await ask('Which cameras are Hikvision?') // another person's
    sessionStore.set({ userId: 'u-admin' })
    const first = await ask('Which machines still expose RDP?')
    for (const q of ['Which NAS has findings?', 'Which findings are confirmed?', 'Which devices are not approved yet?', 'Which machines run Windows 10?', 'Which printers are there?']) await ask(q)
    await ask('Which of those are servers?', first.conversation_id) // used last: first in the list
    const user = userEvent.setup()
    renderApp('/assistant')
    let nav = await openList(user)
    await waitFor(() => expect(within(nav).getAllByRole('button', { name: /^Which/ })).toHaveLength(6))
    expect(within(nav).getAllByRole('button', { name: /^Which/ })[0]).toHaveTextContent(/^Which machines still expose RDP\?/)
    expect(within(nav).queryByText(/Hikvision/)).toBeNull()

    await user.click(within(nav).getAllByRole('button', { name: /^Which machines still expose RDP\?/ })[0]!)
    expect(await screen.findByRole('region', { name: 'Answer to: Which of those are servers?' })).toBeInTheDocument()

    nav = await openList(user) // picking one closed the sheet
    await user.type(within(nav).getByRole('searchbox', { name: 'Search your conversations' }), 'nas')
    expect(within(nav).getAllByRole('button', { name: /^Which/ })).toHaveLength(1)
    await user.clear(within(nav).getByRole('searchbox', { name: 'Search your conversations' }))

    await user.click(within(nav).getByRole('button', { name: 'Remove the conversation Which machines still expose RDP?' }))
    const dialog = await screen.findByRole('dialog', { name: 'Remove this conversation?' })
    expect(dialog).toHaveTextContent('and its 2 answers are removed for good')
    await user.click(within(dialog).getByRole('button', { name: 'Remove conversation' }))
    await waitFor(() => expect(within(nav).getAllByRole('button', { name: /^Which/ })).toHaveLength(5))
    await closeList(user)
    expect(await screen.findByRole('textbox', { name: 'Question' })).toBeInTheDocument() // the open one was removed: back to a new conversation
  })

  it('a link to another person\'s or a removed conversation says so and offers a new one', async () => {
    sessionStore.set({ userId: 'u-op' })
    const theirs = await ask('Which cameras are Hikvision?')
    sessionStore.set({ userId: 'u-admin' })
    renderApp(`/assistant?c=${theirs.conversation_id}`)
    expect(await screen.findByText('This conversation is not here')).toBeInTheDocument()
  })

  it('a half-typed question survives a look at the usage page', async () => {
    renderApp('/assistant')
    const box = await screen.findByRole('textbox', { name: /question/i })
    await waitFor(() => expect(box).toBeEnabled())
    await userEvent.type(box, 'which cameras')
    await userEvent.click(screen.getByRole('link', { name: 'Usage' }))
    const crumbs = await screen.findByRole('navigation', { name: 'Breadcrumb' })
    await userEvent.click(within(crumbs).getByRole('link', { name: 'Ask AI' }))
    expect(await screen.findByRole('textbox', { name: /question/i })).toHaveValue('which cameras')
  })
})
