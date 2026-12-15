// The forecast under a "… now" button: what the box says a press would do (GET /runs/forecast), shown before the press.
import { afterEach, describe, expect, it, vi } from 'vitest'
import { toast } from 'sonner'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { QueryClientProvider } from '@tanstack/react-query'
import { createMemoryRouter, RouterProvider } from 'react-router'
import { http, HttpResponse } from 'msw'
import { makeQueryClient } from '@/app/App'
import { renderApp } from '@/test/render'
import { sessionStore } from '@/mocks/stores'
import { exposureTreeStore, externalScanState } from '@/features/exposure/mocks'
import { server } from '@/test/server'
import { ScanNowButton } from './ScanNow'

vi.mock('sonner', async (orig) => { const m = await orig<typeof import('sonner')>(); return { ...m, toast: Object.assign(vi.fn(), { success: vi.fn(), error: vi.fn() }) } })
const T = { timeout: 4000 }
function renderHere(node: React.ReactNode, userId: 'u-admin' | 'u-op' = 'u-admin') {
  sessionStore.set({ userId })
  const router = createMemoryRouter([{ path: '*', element: node }], { initialEntries: ['/devices/a-nas02'] })
  return render(<QueryClientProvider client={makeQueryClient()}><RouterProvider router={router} /></QueryClientProvider>)
}
const asked: string[] = []
const listen = () => server.events.on('request:start', ({ request }) => { if (request.url.includes('/runs/forecast')) asked.push(new URL(request.url).search) })
afterEach(() => { server.events.removeAllListeners(); asked.length = 0 })

describe('the forecast line under a "… now" button', () => {
  it('says nothing when the run would start at once', async () => {
    listen()
    renderHere(<ScanNowButton targets="lan" forecast />)
    await waitFor(() => expect(asked).toEqual(['?action=lan_sweep']), T)
    expect(await screen.findByRole('button', { name: 'Scan network now' })).toBeEnabled()
    expect(screen.queryByTestId('forecast-line')).toBeNull()
  })

  it('a device outside the automatic scans: the line says the press asks first, and the button stays on', async () => {
    server.use(http.get('*/api/v1/runs/forecast', () => HttpResponse.json({ starts: 'refused', reason: 'needs_consent', message: 'NAS-PHOTOS is outside the automatic scans.', after_run: null, ahead: 0, wait_s: null, retry_after_s: null })))
    renderHere(<ScanNowButton targets={['a-nas02']} forecast />)
    const line = await screen.findByTestId('forecast-line', undefined, T)
    expect(line).toHaveTextContent('This device is outside the automatic scans: pressing asks you to confirm first.')
    expect(line).toHaveAttribute('data-starts', 'ask')
    expect(screen.getByRole('button', { name: 'Check this device now' })).toBeEnabled()
  })

  it('shows the box\'s sentence, as written, when the press would queue behind a run', async () => {
    renderHere(<><ScanNowButton targets={['a-nas02']} /><ScanNowButton targets="lan" forecast /></>)
    await userEvent.click(await screen.findByRole('button', { name: 'Check this device now' }))
    const line = await screen.findByTestId('forecast-line', undefined, T)
    expect(line).toHaveTextContent(/^Queued behind “/)
    expect(line).toHaveAttribute('data-starts', 'after')
    expect(screen.getByRole('button', { name: 'Scan network now' })).toBeEnabled()
  })

  it('disables a press the box would refuse and says why and when it can be pressed again', async () => {
    server.use(http.get('*/api/v1/runs/forecast', () => HttpResponse.json({ starts: 'refused', reason: 'too_soon', after_run: null, ahead: 0, wait_s: null, retry_after_s: 300, message: 'A network scan ran a few minutes ago.' })))
    renderHere(<ScanNowButton targets="lan" forecast />)
    const line = await screen.findByTestId('forecast-line', undefined, T)
    expect(line).toHaveTextContent('A network scan ran a few minutes ago. You can press it again in about 5 minutes.')
    expect(line).toHaveClass('text-warn')
    expect(screen.getByRole('button', { name: 'Scan network now' })).toBeDisabled()
  })

  it('asks nothing for a person who may not press the button', async () => {
    listen()
    renderHere(<ScanNowButton targets={['a-nas02']} forecast />, 'u-op')
    expect(await screen.findByText('Requires Admin role')).toBeInTheDocument()
    await new Promise((r) => setTimeout(r, 300)) // a negative check: give a request that must not exist time to appear
    expect(asked).toEqual([])
  })
})

describe('Scan again on the run page of a public scan that ended partly done', () => {
  it('starts a new scan of the same target, with the box\'s forecast under the button, and is not offered on a run that finished', async () => {
    sessionStore.set({ userId: 'u-admin' })
    const node = exposureTreeStore.get().find((n) => externalScanState(n.id)?.refusal === null)!
    const run = await (await fetch(`${location.origin}/api/v1/runs/run-m5`)).json()
    server.use(http.get('*/api/v1/runs/run-m5', () => HttpResponse.json({ ...run, status: 'partial', can_resume: false, subject: { kind: 'target', id: node.id, label: node.value } })))
    const asked: string[] = []
    server.events.on('request:start', ({ request }) => { if (request.method === 'POST') asked.push(new URL(request.url).pathname) })
    renderApp('/runs/run-m5')
    const button = await screen.findByRole('button', { name: 'Scan again' }, T)
    await userEvent.click(button)
    await waitFor(() => expect(asked).toEqual([`/api/v1/exposure/tree/${node.id}/scan`]), T)
    await waitFor(() => expect(toast.success).toHaveBeenCalledWith(expect.stringMatching(/^Scan of .+ (started|queued)/), expect.objectContaining({ action: expect.objectContaining({ label: 'Open the new run' }) })), T)
  })

  it('is not offered when the run is done', async () => {
    sessionStore.set({ userId: 'u-admin' })
    renderApp('/runs/run-m5')
    await screen.findByRole('heading', { name: 'Scan of www.example.com' }, T)
    expect(screen.queryByRole('button', { name: 'Scan again' })).toBeNull()
  })
})
