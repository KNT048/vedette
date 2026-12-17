// The finding page in tabs: the Summary opens first and holds only what a person needs to act (what to do, why it matters, whether
// the device is affected), each row linking to the tab with the rest; the long blocks (the steps, the evidence, Have I been hit?, Ask
// AI, the history) wait in their own tabs, and the vendor's long text in the Fix tab is behind one click.
import { describe, expect, it } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { getResponse, http, HttpResponse } from 'msw'
import { renderApp } from '@/test/render'
import { server } from '@/test/server'
import { handlers } from '@/mocks/handlers'
import { sessionStore } from '@/mocks/stores'

const TABS = ['Summary', 'Fix', 'Evidence', 'Compromise', 'Ask AI', 'History']

describe('finding page tabs', () => {
  it('opens on a short Summary: what to do, why it matters, whether the device is affected; the long blocks wait in their tabs', async () => {
    sessionStore.set({ userId: 'u-admin' })
    renderApp('/findings/f-2')
    const tabs = await screen.findByRole('tablist', { name: 'Finding sections' })
    expect(within(tabs).getAllByRole('tab').map((t) => t.textContent?.trim())).toEqual(TABS)
    expect(within(tabs).getByRole('tab', { name: 'Summary' })).toHaveAttribute('aria-selected', 'true')
    const summary = await screen.findByTestId('finding-summary')
    expect(within(summary).getAllByRole('heading', { level: 2 }).map((h) => h.textContent)).toEqual(['What to do', 'Why it matters', 'Are you affected?'])
    // the rest is not on the first screen
    expect(screen.queryByRole('heading', { name: '1. Install the patch' })).toBeNull()
    expect(screen.queryByRole('heading', { name: 'How to check it yourself' })).toBeNull()
    expect(screen.queryByRole('heading', { name: 'Have I been hit?' })).toBeNull()
    // the device and the references stay beside every tab
    expect(screen.getByRole('complementary', { name: 'Device and history' })).toBeInTheDocument()
  })

  it('each Summary row links to its full tab', async () => {
    sessionStore.set({ userId: 'u-admin' })
    renderApp('/findings/f-2')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('link', { name: /^All the steps/ }))
    expect(await screen.findByRole('heading', { name: '1. Install the patch' })).toBeInTheDocument()
    expect(screen.getByRole('tab', { name: 'Fix' })).toHaveAttribute('aria-selected', 'true')
    await user.click(screen.getByRole('tab', { name: 'Summary' }))
    await user.click(await screen.findByRole('link', { name: /^How Vedette knows/ }))
    expect(await screen.findByRole('heading', { name: 'How to check it yourself' })).toBeInTheDocument()
    expect(screen.getByRole('tab', { name: 'Evidence' })).toHaveAttribute('aria-selected', 'true')
  })

  it("keeps the vendor's long solution text behind one click in the Fix tab", async () => {
    sessionStore.set({ userId: 'u-admin' })
    const text = 'The following software releases have been updated to resolve this specific issue: 1.0.1, 1.1.2 and all subsequent releases.'
    server.use(http.get('*/api/v1/feeds/cve/:id', async ({ request }) => {
      const r = await getResponse(handlers, request.clone())
      if (!r || !r.ok) return r
      return HttpResponse.json({ ...(await r.json() as object), solution: text })
    }))
    renderApp('/findings/f-2?tab=fix')
    const more = await screen.findByText("The vendor's full text")
    const details = more.closest('details')!
    expect(details).not.toHaveAttribute('open')
    await userEvent.setup().click(more)
    await waitFor(() => expect(details).toHaveAttribute('open'))
    expect(within(details).getByText(text)).toBeVisible()
  })

  it('a closed finding has no "What to do" row; its steps and evidence stay in their tabs', async () => {
    sessionStore.set({ userId: 'u-admin' })
    server.use(http.get('*/api/v1/findings/f-2', async ({ request }) => {
      const r = await getResponse(handlers, request.clone())
      const f = await r!.json() as Record<string, unknown>
      return HttpResponse.json({ ...f, status: 'patched', resolved_by: 'it@acme.example', resolved_at: '2026-12-01T08:00:00Z' })
    }))
    renderApp('/findings/f-2')
    const summary = await screen.findByTestId('finding-summary')
    expect(within(summary).getAllByRole('heading', { level: 2 }).map((h) => h.textContent)).toEqual(['Why it matters', 'Are you affected?'])
    await userEvent.setup().click(screen.getByRole('tab', { name: 'Fix' }))
    expect(await screen.findByRole('heading', { name: '1. Install the patch' })).toBeInTheDocument()
  })
})
