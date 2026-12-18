// A profile can pass its connection test and still fail its real calls (a gateway that cuts a long answer): the profile's row says
// so from GET /ai/profiles' health, never "Used ..." alone, and its drawer names the last failure.
import { describe, expect, it } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router'
import { http, HttpResponse } from 'msw'
import { makeQueryClient } from '@/app/App'
import { server } from '@/test/server'
import { sessionStore } from '@/mocks/stores'
import AiSettings from './AiSettings'

const T = { timeout: 5000 }
const REASON = 'Gateway model: provider server error (HTTP 524)'

describe('AI model health from real calls', () => {
  it('a model whose last call failed reads as failing, with the count and the last failure in its drawer', async () => {
    const profile = { id: 'p-gw', name: 'Gateway model', kind: 'custom', api_style: 'openai', base_url: 'https://gw.example.net/v1', model: 'm-1', key_last4: '1111', key_lost: false,
      location: 'cloud', monthly_budget: null, usable: true, used_month: 30_800, last_test: { at: '2026-12-18T02:34:14.117Z', ok: true, detail: '' },
      health: { calls: 9, failed: 7, last_ok: '2026-12-18T03:01:57.014Z', last_failure: { at: '2026-12-18T03:05:00.000Z', reason: REASON } } }
    server.use(http.get('*/api/v1/ai/profiles', () => HttpResponse.json({ items: [profile] })))
    sessionStore.set({ userId: 'u-admin' })
    const qc = makeQueryClient()
    const user = userEvent.setup()
    render(<QueryClientProvider client={qc}><MemoryRouter><AiSettings /></MemoryRouter></QueryClientProvider>)
    await waitFor(() => expect(qc.getQueryData(['me'])).toBeTruthy(), T)
    expect(await screen.findByText('Failing: 7 of 9 calls in 24 h', undefined, T)).toBeInTheDocument()
    expect(screen.queryByText(/^Used /)).not.toBeInTheDocument()
    await user.click(await screen.findByText('Gateway model', undefined, T))
    expect(await screen.findByTestId('profile-failure', undefined, T)).toHaveTextContent(REASON)
  })

  it('a model that answered after some failures reads as used, with the day\'s failures', async () => {
    const profile = { id: 'p-gw', name: 'Gateway model', kind: 'custom', api_style: 'openai', base_url: 'https://gw.example.net/v1', model: 'm-1', key_last4: '1111', key_lost: false,
      location: 'cloud', monthly_budget: null, usable: true, used_month: 30_800, last_test: null,
      health: { calls: 9, failed: 2, last_ok: new Date(Date.now() - 60_000).toISOString(), last_failure: { at: new Date(Date.now() - 600_000).toISOString(), reason: REASON } } }
    server.use(http.get('*/api/v1/ai/profiles', () => HttpResponse.json({ items: [profile] })))
    sessionStore.set({ userId: 'u-admin' })
    const qc = makeQueryClient()
    render(<QueryClientProvider client={qc}><MemoryRouter><AiSettings /></MemoryRouter></QueryClientProvider>)
    expect(await screen.findByText(/· 2 of 9 calls failed in 24 h$/, undefined, T)).toBeInTheDocument()
  })
})
