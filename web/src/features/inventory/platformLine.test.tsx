// A person's answer about the system a software line runs on (INV-60), on the device's Software tab: what they said, who and when,
// and Clear in the line's menu, which asks again and says what came of it from the box's answer.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from '@/test/render'
import { server } from '@/test/server'
import { assetsStore } from '@/mocks/stores'
import { questions } from '@/features/findings/modelMocks'
import { ensureBox } from './mocks'

vi.setConfig({ testTimeout: 30_000 })
const T = { timeout: 5000 }
beforeEach(() => {
  ensureBox()
  // the sample switch's OpenSSH line answered "Another system" (its question then closes)
  assetsStore.update((l) => l.map((a) => (a.id !== 'a-sw02' ? a : { ...a, software: a.software.map((s) => (s.id === 's-sw02-ssh' ? { ...s, platform: { not: ['alpine'], by: 'op@acme.example', at: '2026-12-10T09:21:00.000Z' } } : s)) })))
  questions.update((l) => l.filter((q) => q.id !== 'fq-sw02-platform'))
})
afterEach(() => { server.events.removeAllListeners() })

const sent = () => {
  const out: unknown[] = []
  server.events.on('request:start', async ({ request }) => { if (request.method === 'PATCH') out.push(await request.clone().json()) })
  return out
}

describe('the system answer on a software line', () => {
  it('says what was said, by whom and when; Clear asks again and says what came of it', async () => {
    const user = userEvent.setup()
    const body = sent()
    renderApp('/devices/a-sw02?tab=software')
    const note = await screen.findByTestId('software-platform', undefined, T)
    expect(note).toHaveTextContent(/^Runs on none of Alpine LinuxSet by op@acme\.example on 10 Dec 2026$/)
    await user.click(screen.getAllByRole('button', { name: 'Actions for OpenSSH' })[0]!)
    await user.click(await screen.findByRole('menuitem', { name: 'Clear the system answer' }))
    await waitFor(() => expect(screen.queryByTestId('software-platform')).toBeNull(), T)
    expect(body).toEqual([{ platform: {} }])
    expect(assetsStore.get().find((a) => a.id === 'a-sw02')!.software.find((s) => s.id === 's-sw02-ssh')!.platform).toBeUndefined()
    expect(assetsStore.get().find((a) => a.id === 'a-sw02')!.os?.value).toBe('FreeBSD') // the device's OS is untouched
  })

  it('a viewer sees the answer; the line\'s menu, where Clear is, is locked with the role it needs', async () => {
    renderApp('/devices/a-sw02?tab=software', { role: 'viewer' })
    expect(await screen.findByTestId('software-platform', undefined, T)).toHaveTextContent('Runs on none of Alpine Linux')
    for (const more of screen.getAllByRole('button', { name: 'Actions for OpenSSH' })) {
      expect(more).toBeDisabled()
      expect(more).toHaveAttribute('title', expect.stringMatching(/Operator/))
    }
  })
})
