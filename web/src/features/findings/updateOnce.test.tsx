// "I updated it" on the finding page is one action per device: a finding on two agent-read software lines (Java 8 and Java 21) asks the
// agent once, says once that the agent is away, and sits with Decide in the header's actions.
import { describe, expect, it } from 'vitest'
import { screen, within } from '@testing-library/react'
import { http, HttpResponse } from 'msw'
import { renderApp } from '@/test/render'
import { server } from '@/test/server'
import { modulesStore } from '@/mocks/stores'

const T = { timeout: 8000 }

describe('Finding page: I updated it', () => {
  it('two agent-read lines of the CVE give one ask and one note, beside Decide', async () => {
    modulesStore.update((l) => l.map((m) => (m.id === 'agent-intake' ? { ...m, enabled: true } : m)))
    const line = (id: string, display: string, version: string) => ({ id, display, version, vendor: 'oracle', product: 'jre', source: 'agent', kev_cves: ['CVE-2026-114938'] })
    server.use(
      http.get('*/api/v1/inventory/devices/a-pc01', () => HttpResponse.json({ asset: { id: 'a-pc01', is_box: false, software: [line('s-j8', 'Java 8 Update 491 (64-bit)', '8.0.4910'), line('s-j21', 'Eclipse Temurin JDK 21', '21.0.7')] } })),
      http.get('*/api/v1/inventory/agents/devices/a-pc01/report', () => HttpResponse.json({ agent: 'osquery', asked_at: null, ask_again_at: null, last_seen: '2026-12-08T05:22:00Z', state: 'quiet', quiet_since: '2026-12-08T05:22:00Z', rhythm_s: 300, off: false, os: 'windows', stale: true, wazuh_interval_minutes: null })),
    )
    renderApp('/findings/fv-pc01-java8-1')
    const header = (await screen.findByRole('heading', { level: 1 }, T)).closest('header')!
    expect(await within(header).findByRole('button', { name: 'I updated it: ask the agent now' }, T)).toBeInTheDocument()
    expect(within(header).getAllByRole('button', { name: 'I updated it: ask the agent now' })).toHaveLength(1)
    expect(within(header).getAllByText(/^The agent on PC-ACCOUNTS-01 has not called Vedette since /)).toHaveLength(1)
    expect(within(header).getByRole('button', { name: 'Close…' })).toBeInTheDocument()
  })

  it('Ask AI explains the finding: one button, no firewall configuration to choose', async () => {
    renderApp('/findings/fv-pc01-java8-1?tab=ai')
    const section = (await screen.findByRole('heading', { name: 'Ask AI' }, T)).closest('section')!
    expect(within(section).getByRole('button', { name: 'Ask AI' })).toBeInTheDocument()
    expect(within(section).queryByRole('radiogroup')).toBeNull()
    expect(screen.queryByText('Write a firewall configuration')).toBeNull()
  })
})
