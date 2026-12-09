// The channel list says each channel's last delivery from the box's answer (Channel.last_delivery), not from the first rows of the history.
import { describe, expect, it } from 'vitest'
import { screen, within } from '@testing-library/react'
import { getResponse, http, HttpResponse } from 'msw'
import { renderApp } from '@/test/render'
import { server } from '@/test/server'
import { handlers } from '@/mocks/handlers'
import type { Channel } from './types'

describe('alert channels: last delivery', () => {
  it('shows the last delivery of a channel that is absent from the history, and does not read the history', async () => {
    const asked: string[] = []
    const listener = ({ request }: { request: Request }) => asked.push(new URL(request.url).pathname)
    server.events.on('request:start', listener)
    server.use(
      http.get('*/api/v1/notify/history', () => HttpResponse.json({ items: [], not_sent: [], suppressed: { count: 0, days: 7 } })),
      http.get('*/api/v1/notify/channels', async ({ request }) => {
        const kept = await getResponse(handlers, request.clone()).then((r) => r!.json() as Promise<{ channels: Channel[] }>)
        const at = new Date(Date.now() - 3 * 3_600_000).toISOString()
        return HttpResponse.json({ ...kept, channels: kept.channels.map((c) => (c.type === 'telegram' ? { ...c, configured: true, last_delivery: { at, ok: true, delayed: false } } : c)) })
      }),
    )
    try {
      renderApp('/settings/channels')
      const list = await screen.findByRole('list', { name: /channels/i })
      const item = (await within(list).findAllByRole('listitem')).find((li) => /Telegram/.test(li.textContent ?? ''))!
      expect(item.textContent).toMatch(/Sent 3 hours ago/)
      expect(item.textContent).not.toMatch(/Nothing sent yet/)
    } finally {
      server.events.removeListener('request:start', listener)
    }
    expect(asked).not.toContain('/api/v1/notify/history')
  })
})
