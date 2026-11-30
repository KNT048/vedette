// After a backup restored without its decryption key, the box cannot read the block list token. The Block list tab still shows what
// the firewall enforces (the entries, the last pull, the token's last 4 characters), says why there is no address, and keeps
// Regenerate token reachable; Regenerate shows the new address.
import { describe, expect, it, vi } from 'vitest'
import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { renderApp } from '@/test/render'
import { server } from '@/test/server'

// AI response is hidden in the v1 GUI (POST_V1_IN_UI false) but its screens are kept; run them as offered,
// as response.test.tsx does.
const postV1 = vi.hoisted(() => ({ POST_V1_IN_UI: true }))
vi.mock('@/lib/postV1', () => postV1)

const T = { timeout: 5000 }

describe('Block list after a restore without the decryption key', () => {
  it('token_lost: the entries and the last pull stay, the notice says why, and Regenerate token makes a new address', async () => {
    let regenerated = false
    const entry = { value: '198.51.100.7', source: 'Honeypot', reason: 'SSH brute force', added_at: '2026-11-20T08:00:00Z', expires_at: null }
    const lost = { url: '', token_last4: 'beef', entries: [entry], last_fetch: { at: '2026-11-29T10:00:00Z', from: '192.168.1.1' }, token_lost: true }
    const view = { url: 'https://box.example:8443/api/v1/response/blocklist/0123456789abcdef0123456789abcdef.txt', token_last4: 'cdef', entries: [entry], last_fetch: null, token_lost: false }
    server.use(
      http.get('*/api/v1/response/blocklist', () => HttpResponse.json(regenerated ? view : lost)),
      http.post('*/api/v1/response/blocklist/token', () => { regenerated = true; return HttpResponse.json(view) }),
    )
    const user = userEvent.setup()
    renderApp('/response#blocklist')
    expect(await screen.findByText('This box cannot show the block list address', undefined, T)).toBeInTheDocument()
    expect(screen.getByText(/token ending in beef/)).toBeInTheDocument()
    expect(screen.getAllByText('198.51.100.7').length).toBeGreaterThan(0)
    expect(screen.getByText(/192\.168\.1\.1/)).toBeInTheDocument()
    expect(screen.queryByText('Block list address (LAN only)')).not.toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Regenerate token' }))
    const dialog = await screen.findByRole('dialog', { name: 'Regenerate the token?' }, T)
    await user.click(within(dialog).getByRole('button', { name: 'Regenerate token' }))
    expect(await screen.findByText(view.url, undefined, T)).toBeInTheDocument()
    expect(screen.queryByText('This box cannot show the block list address')).not.toBeInTheDocument()
  })
})
